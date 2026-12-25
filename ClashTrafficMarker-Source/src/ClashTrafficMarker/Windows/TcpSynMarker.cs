using System.Buffers.Binary;

namespace ClashTrafficMarker.Windows;

/// <summary>
/// Describes the outcome of attempting to add the Mihomo TCP SYN marker.
/// </summary>
public enum TcpSynMarkResult
{
    Marked,
    NotIpv4,
    NotTcp,
    Fragmented,
    NotInitialSyn,
    AlreadyMarked,
    MalformedPacket,
    OptionsFull,
    PacketTooLarge
}

/// <summary>
/// Adds an RFC 6994 experimental TCP option to an unfragmented IPv4 initial SYN.
/// This class only transforms packet bytes; it does not capture or inject packets.
/// </summary>
public static class TcpSynMarker
{
    public const byte ExperimentalOptionKind = 253;
    public const ushort ExperimentalId = 0x4D48;
    private const int ExperimentalOptionLength = 4;

    /// <summary>
    /// Attempts to mark an IPv4 TCP initial SYN.
    /// On any result other than <see cref="TcpSynMarkResult.Marked"/>,
    /// <paramref name="markedPacket"/> references the original packet.
    /// </summary>
    public static TcpSynMarkResult TryMark(
        byte[] packet,
        out byte[] markedPacket)
    {
        ArgumentNullException.ThrowIfNull(packet);
        markedPacket = packet;

        if (packet.Length < 20)
            return TcpSynMarkResult.MalformedPacket;

        if ((packet[0] >> 4) != 4)
            return TcpSynMarkResult.NotIpv4;

        int ipHeaderLength = (packet[0] & 0x0F) * 4;
        if (ipHeaderLength < 20 || ipHeaderLength > 60 ||
            packet.Length < ipHeaderLength)
        {
            return TcpSynMarkResult.MalformedPacket;
        }

        if (packet[9] != 6)
            return TcpSynMarkResult.NotTcp;

        int ipTotalLength = BinaryPrimitives.ReadUInt16BigEndian(
            packet.AsSpan(2, 2));

        if (ipTotalLength < ipHeaderLength + 20 ||
            ipTotalLength > packet.Length)
        {
            return TcpSynMarkResult.MalformedPacket;
        }

        ushort fragmentField = BinaryPrimitives.ReadUInt16BigEndian(
            packet.AsSpan(6, 2));

        // Reject both non-initial fragments and packets with MF set.
        if ((fragmentField & 0x3FFF) != 0)
            return TcpSynMarkResult.Fragmented;

        int tcpOffset = ipHeaderLength;
        int tcpSegmentLength = ipTotalLength - ipHeaderLength;
        int tcpHeaderLength = (packet[tcpOffset + 12] >> 4) * 4;

        if (tcpHeaderLength < 20 ||
            tcpHeaderLength > 60 ||
            tcpHeaderLength > tcpSegmentLength)
        {
            return TcpSynMarkResult.MalformedPacket;
        }

        byte tcpFlags = packet[tcpOffset + 13];
        if ((tcpFlags & 0x02) == 0 || (tcpFlags & 0x10) != 0)
            return TcpSynMarkResult.NotInitialSyn;

        int optionsLength = tcpHeaderLength - 20;
        int insertOffsetInOptions = optionsLength;
        bool foundEndOfOptions = false;
        int optionOffset = 0;

        while (optionOffset < optionsLength)
        {
            byte kind = packet[tcpOffset + 20 + optionOffset];

            if (kind == 0) // End of Option List.
            {
                insertOffsetInOptions = optionOffset;
                foundEndOfOptions = true;
                break;
            }

            if (kind == 1) // No-Operation.
            {
                optionOffset++;
                continue;
            }

            if (optionOffset + 1 >= optionsLength)
                return TcpSynMarkResult.MalformedPacket;

            int optionLength =
                packet[tcpOffset + 20 + optionOffset + 1];

            if (optionLength < 2 ||
                optionOffset + optionLength > optionsLength)
            {
                return TcpSynMarkResult.MalformedPacket;
            }

            if (kind == 253 || kind == 254)
            {
                if (optionLength < ExperimentalOptionLength)
                    return TcpSynMarkResult.MalformedPacket;

                ushort existingId = BinaryPrimitives.ReadUInt16BigEndian(
                    packet.AsSpan(
                        tcpOffset + 20 + optionOffset + 2,
                        2));

                if (existingId == ExperimentalId)
                    return TcpSynMarkResult.AlreadyMarked;
            }

            optionOffset += optionLength;
        }

        // The EOL flag is intentionally retained for clarity: when present,
        // insertion occurs immediately before EOL; otherwise it occurs at
        // the end of the parsed option area.
        _ = foundEndOfOptions;

        if (optionsLength + ExperimentalOptionLength > 40 ||
            tcpHeaderLength + ExperimentalOptionLength > 60)
        {
            return TcpSynMarkResult.OptionsFull;
        }

        if (ipTotalLength + ExperimentalOptionLength > ushort.MaxValue)
            return TcpSynMarkResult.PacketTooLarge;

        int absoluteInsertOffset =
            tcpOffset + 20 + insertOffsetInOptions;

        byte[] result = new byte[packet.Length + ExperimentalOptionLength];

        packet.AsSpan(0, absoluteInsertOffset).CopyTo(result);
        result[absoluteInsertOffset] = ExperimentalOptionKind;
        result[absoluteInsertOffset + 1] = ExperimentalOptionLength;
        BinaryPrimitives.WriteUInt16BigEndian(
            result.AsSpan(absoluteInsertOffset + 2, 2),
            ExperimentalId);
        packet.AsSpan(absoluteInsertOffset).CopyTo(
            result.AsSpan(absoluteInsertOffset + ExperimentalOptionLength));

        int newIpTotalLength = ipTotalLength + ExperimentalOptionLength;
        BinaryPrimitives.WriteUInt16BigEndian(
            result.AsSpan(2, 2),
            (ushort)newIpTotalLength);

        int newTcpHeaderLength = tcpHeaderLength + ExperimentalOptionLength;
        result[tcpOffset + 12] = (byte)(
            (result[tcpOffset + 12] & 0x0F) |
            ((newTcpHeaderLength / 4) << 4));

        // Recalculate the IPv4 header checksum.
        result[10] = 0;
        result[11] = 0;
        ushort ipChecksum = ComputeChecksum(
            result.AsSpan(0, ipHeaderLength));
        BinaryPrimitives.WriteUInt16BigEndian(
            result.AsSpan(10, 2),
            ipChecksum);

        // Recalculate TCP checksum over the IPv4 pseudo-header and segment.
        int newTcpSegmentLength = newIpTotalLength - ipHeaderLength;
        int tcpChecksumOffset = tcpOffset + 16;
        result[tcpChecksumOffset] = 0;
        result[tcpChecksumOffset + 1] = 0;

        Span<byte> pseudoHeader = stackalloc byte[12];
        result.AsSpan(12, 8).CopyTo(pseudoHeader);
        pseudoHeader[8] = 0;
        pseudoHeader[9] = 6;
        BinaryPrimitives.WriteUInt16BigEndian(
            pseudoHeader.Slice(10, 2),
            (ushort)newTcpSegmentLength);

        uint tcpSum = AddWords(pseudoHeader, 0);
        tcpSum = AddWords(
            result.AsSpan(tcpOffset, newTcpSegmentLength),
            tcpSum);

        ushort tcpChecksum = FinishChecksum(tcpSum);
        BinaryPrimitives.WriteUInt16BigEndian(
            result.AsSpan(tcpChecksumOffset, 2),
            tcpChecksum);

        markedPacket = result;
        return TcpSynMarkResult.Marked;
    }

    private static ushort ComputeChecksum(ReadOnlySpan<byte> data)
    {
        return FinishChecksum(AddWords(data, 0));
    }

    private static uint AddWords(ReadOnlySpan<byte> data, uint sum)
    {
        int offset = 0;

        while (offset + 1 < data.Length)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(
                data.Slice(offset, 2));
            offset += 2;
        }

        if (offset < data.Length)
            sum += (uint)data[offset] << 8;

        return sum;
    }

    private static ushort FinishChecksum(uint sum)
    {
        while ((sum >> 16) != 0)
            sum = (sum & 0xFFFF) + (sum >> 16);

        return (ushort)~sum;
    }
}
