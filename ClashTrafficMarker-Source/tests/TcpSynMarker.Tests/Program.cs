using System.Buffers.Binary;
using ClashTrafficMarker.Windows;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static int Main()
    {
        Run("marks a plain IPv4 TCP SYN", TestPlainSyn);
        Run("preserves TCP payload and recalculates checksums", TestPayloadAndChecksums);
        Run("inserts before End-of-Option-List", TestEolInsertion);
        Run("does not mark SYN-ACK", () => TestRejectedFlags(0x12));
        Run("does not mark SYN-RST", () => TestRejectedFlags(0x06));
        Run("allows ECN SYN flags", TestEcnSyn);
        Run("rejects non-IPv4 packets", TestNotIpv4);
        Run("rejects non-TCP packets", TestNotTcp);
        Run("rejects fragmented packets", TestFragmented);
        Run("detects an existing marker", TestAlreadyMarked);
        Run("rejects malformed TCP options", TestMalformedOption);
        Run("rejects a full TCP option area", TestOptionsFull);
        Run("rejects an invalid IP total length", TestInvalidIpLength);
        Run("drops bytes beyond the IPv4 total length", TestTrailingBytes);
        Run("randomized valid SYN packets preserve options and payload", TestRandomizedValidPackets);
        Run("randomized malformed packets never throw or mutate input", TestRandomizedMalformedPackets);

        Console.WriteLine();
        Console.WriteLine($"RESULT: passed={_passed}, failed={_failed}");
        return _failed == 0 ? 0 : 1;
    }

    private static void Run(string name, Action test)
    {
        try
        {
            test();
            _passed++;
            Console.WriteLine($"PASS {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine($"FAIL {name}: {ex.Message}");
        }
    }

    private static void TestRandomizedMalformedPackets()
    {
        Random random = new(0xBAD5EED);

        for (int iteration = 0; iteration < 10000; iteration++)
        {
            int length = random.Next(0, 257);
            byte[] packet = new byte[length];
            random.NextBytes(packet);

            TcpSynMarkResult status = TcpSynMarker.TryMark(
                packet,
                out byte[] marked);

            if (status != TcpSynMarkResult.Marked)
                Same(packet, marked);
            else
                ValidateChecksums(marked);
        }
    }

    private static void TestRandomizedValidPackets()
    {
        Random random = new(0x4D48);

        for (int iteration = 0; iteration < 512; iteration++)
        {
            int optionUnits = random.Next(0, 10);
            byte[] options = new byte[optionUnits * 4];

            for (int unit = 0; unit < optionUnits; unit++)
            {
                int offset = unit * 4;
                if (random.Next(2) == 0)
                {
                    options[offset] = 1;
                    options[offset + 1] = 1;
                    options[offset + 2] = 1;
                    options[offset + 3] = 1;
                }
                else
                {
                    options[offset] = 2;
                    options[offset + 1] = 4;
                    options[offset + 2] = (byte)random.Next(256);
                    options[offset + 3] = (byte)random.Next(256);
                }
            }

            byte[] payload = new byte[random.Next(0, 2049)];
            random.NextBytes(payload);
            byte[] packet = BuildPacket(options: options, payload: payload);

            TcpSynMarkResult status = TcpSynMarker.TryMark(
                packet,
                out byte[] marked);

            Equal(TcpSynMarkResult.Marked, status);
            Equal(packet.Length + 4, marked.Length);
            SequenceEqual(options, marked.AsSpan(40, options.Length).ToArray());
            SequenceEqual(payload, marked.AsSpan(40 + options.Length + 4).ToArray());
            Equal((byte)253, marked[40 + options.Length]);
            Equal((byte)4, marked[41 + options.Length]);
            Equal((ushort)0x4D48, ReadU16(marked, 42 + options.Length));
            ValidateChecksums(marked);
        }
    }

    private static void TestPlainSyn()
    {
        byte[] packet = BuildPacket();
        TcpSynMarkResult status = TcpSynMarker.TryMark(packet, out byte[] marked);
        Equal(TcpSynMarkResult.Marked, status);
        Equal(44, marked.Length);
        Equal(44, (int)ReadU16(marked, 2));
        Equal(6, marked[32] >> 4);
        Equal((byte)253, marked[40]);
        Equal((byte)4, marked[41]);
        Equal((ushort)0x4D48, ReadU16(marked, 42));
        ValidateChecksums(marked);
    }

    private static void TestPayloadAndChecksums()
    {
        byte[] payload = { 0xDE, 0xAD, 0xBE, 0xEF, 0x11 };
        byte[] packet = BuildPacket(payload: payload);
        TcpSynMarkResult status = TcpSynMarker.TryMark(packet, out byte[] marked);
        Equal(TcpSynMarkResult.Marked, status);
        Equal(payload.Length, marked.Length - 44);
        SequenceEqual(payload, marked.AsSpan(44).ToArray());
        ValidateChecksums(marked);
    }

    private static void TestEolInsertion()
    {
        byte[] options = { 2, 4, 0x05, 0xB4, 0, 1, 1, 1 };
        byte[] packet = BuildPacket(options: options);
        TcpSynMarker.TryMark(packet, out byte[] marked);
        Equal((byte)2, marked[40]);
        Equal((byte)4, marked[41]);
        Equal((byte)253, marked[44]);
        Equal((byte)4, marked[45]);
        Equal((ushort)0x4D48, ReadU16(marked, 46));
        Equal((byte)0, marked[48]);
        ValidateChecksums(marked);
    }

    private static void TestRejectedFlags(byte flags)
    {
        byte[] packet = BuildPacket(flags: flags);
        TcpSynMarkResult status = TcpSynMarker.TryMark(packet, out byte[] marked);
        Equal(TcpSynMarkResult.NotInitialSyn, status);
        Same(packet, marked);
    }

    private static void TestEcnSyn()
    {
        byte[] packet = BuildPacket(flags: 0xC2);
        TcpSynMarkResult status = TcpSynMarker.TryMark(packet, out byte[] marked);
        Equal(TcpSynMarkResult.Marked, status);
        ValidateChecksums(marked);
    }

    private static void TestNotIpv4()
    {
        byte[] packet = BuildPacket();
        packet[0] = 0x65;
        AssertUnchanged(packet, TcpSynMarkResult.NotIpv4);
    }

    private static void TestNotTcp()
    {
        byte[] packet = BuildPacket();
        packet[9] = 17;
        AssertUnchanged(packet, TcpSynMarkResult.NotTcp);
    }

    private static void TestFragmented()
    {
        byte[] packet = BuildPacket();
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 0x2000);
        AssertUnchanged(packet, TcpSynMarkResult.Fragmented);

        packet = BuildPacket();
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 1);
        AssertUnchanged(packet, TcpSynMarkResult.Fragmented);
    }

    private static void TestAlreadyMarked()
    {
        byte[] packet = BuildPacket(options: new byte[] { 253, 4, 0x4D, 0x48 });
        AssertUnchanged(packet, TcpSynMarkResult.AlreadyMarked);
    }

    private static void TestMalformedOption()
    {
        byte[] packet = BuildPacket(options: new byte[] { 2, 1, 0, 0 });
        AssertUnchanged(packet, TcpSynMarkResult.MalformedPacket);
    }

    private static void TestOptionsFull()
    {
        byte[] options = Enumerable.Repeat((byte)1, 40).ToArray();
        byte[] packet = BuildPacket(options: options);
        AssertUnchanged(packet, TcpSynMarkResult.OptionsFull);
    }

    private static void TestInvalidIpLength()
    {
        byte[] packet = BuildPacket();
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), 10);
        AssertUnchanged(packet, TcpSynMarkResult.MalformedPacket);
    }

    private static void TestTrailingBytes()
    {
        byte[] packet = BuildPacket();
        byte[] withPadding = packet.Concat(new byte[] { 0xAA, 0xBB, 0xCC }).ToArray();
        TcpSynMarkResult status = TcpSynMarker.TryMark(withPadding, out byte[] marked);
        Equal(TcpSynMarkResult.Marked, status);
        Equal(44, marked.Length);
        ValidateChecksums(marked);
    }

    private static void AssertUnchanged(byte[] packet, TcpSynMarkResult expected)
    {
        TcpSynMarkResult status = TcpSynMarker.TryMark(packet, out byte[] marked);
        Equal(expected, status);
        Same(packet, marked);
    }

    private static byte[] BuildPacket(
        byte[]? options = null,
        byte[]? payload = null,
        byte flags = 0x02)
    {
        options ??= Array.Empty<byte>();
        payload ??= Array.Empty<byte>();
        if (options.Length > 40 || options.Length % 4 != 0)
            throw new ArgumentException("TCP options must be 4-byte aligned and <= 40 bytes.");

        int tcpHeaderLength = 20 + options.Length;
        int totalLength = 20 + tcpHeaderLength + payload.Length;
        byte[] packet = new byte[totalLength];

        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)totalLength);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x1234);
        packet[8] = 64;
        packet[9] = 6;
        packet[12] = 192;
        packet[13] = 0;
        packet[14] = 2;
        packet[15] = 10;
        packet[16] = 198;
        packet[17] = 51;
        packet[18] = 100;
        packet[19] = 20;

        int tcp = 20;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(tcp, 2), 50000);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(tcp + 2, 2), 443);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(tcp + 4, 4), 0x01020304);
        packet[tcp + 12] = (byte)((tcpHeaderLength / 4) << 4);
        packet[tcp + 13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(tcp + 14, 2), 64240);
        options.CopyTo(packet, tcp + 20);
        payload.CopyTo(packet, tcp + tcpHeaderLength);

        RecalculateChecksums(packet);
        return packet;
    }

    private static void RecalculateChecksums(byte[] packet)
    {
        int ipLength = ReadU16(packet, 2);
        int ipHeaderLength = (packet[0] & 0x0F) * 4;
        packet[10] = 0;
        packet[11] = 0;
        WriteU16(packet, 10, FinishChecksum(SumWords(packet.AsSpan(0, ipHeaderLength))));

        int tcpOffset = ipHeaderLength;
        int tcpLength = ipLength - ipHeaderLength;
        packet[tcpOffset + 16] = 0;
        packet[tcpOffset + 17] = 0;
        uint sum = PseudoHeaderSum(packet, tcpLength);
        sum = SumWords(packet.AsSpan(tcpOffset, tcpLength), sum);
        WriteU16(packet, tcpOffset + 16, FinishChecksum(sum));
    }

    private static void ValidateChecksums(byte[] packet)
    {
        int ipHeaderLength = (packet[0] & 0x0F) * 4;
        Equal(0xFFFFu, Fold(SumWords(packet.AsSpan(0, ipHeaderLength))));

        int tcpLength = ReadU16(packet, 2) - ipHeaderLength;
        uint sum = PseudoHeaderSum(packet, tcpLength);
        sum = SumWords(packet.AsSpan(ipHeaderLength, tcpLength), sum);
        Equal(0xFFFFu, Fold(sum));
    }

    private static uint PseudoHeaderSum(byte[] packet, int tcpLength)
    {
        Span<byte> pseudo = stackalloc byte[12];
        packet.AsSpan(12, 8).CopyTo(pseudo);
        pseudo[9] = 6;
        BinaryPrimitives.WriteUInt16BigEndian(pseudo.Slice(10, 2), (ushort)tcpLength);
        return SumWords(pseudo);
    }

    private static uint SumWords(ReadOnlySpan<byte> data, uint sum = 0)
    {
        int i = 0;
        while (i + 1 < data.Length)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2));
            i += 2;
        }
        if (i < data.Length)
            sum += (uint)data[i] << 8;
        return sum;
    }

    private static uint Fold(uint sum)
    {
        while ((sum >> 16) != 0)
            sum = (sum & 0xFFFF) + (sum >> 16);
        return sum;
    }

    private static ushort FinishChecksum(uint sum) => (ushort)~Fold(sum);

    private static ushort ReadU16(byte[] data, int offset) =>
        BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset, 2));

    private static void WriteU16(byte[] data, int offset, ushort value) =>
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(offset, 2), value);

    private static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"Expected {expected}, got {actual}.");
    }

    private static void Same(object expected, object actual)
    {
        if (!ReferenceEquals(expected, actual))
            throw new InvalidOperationException("Expected the original packet reference to be returned.");
    }

    private static void SequenceEqual(byte[] expected, byte[] actual)
    {
        if (!expected.AsSpan().SequenceEqual(actual))
            throw new InvalidOperationException("Byte sequences differ.");
    }
}
