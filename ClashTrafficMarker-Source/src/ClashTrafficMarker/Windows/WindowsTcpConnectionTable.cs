using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

namespace ClashTrafficMarker.Windows;

public sealed record WindowsTcpConnection(
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort,
    uint State,
    uint ProcessId)
{
    public string StateName => WindowsTcpConnectionTable.GetStateName(State);
}

public static class WindowsTcpConnectionTable
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const uint ErrorInsufficientBuffer = 122;
    private const uint ErrorNoData = 232;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr tcpTable,
        ref int outBufferLength,
        bool sort,
        int ipVersion,
        int tableClass,
        uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddress;
        public uint LocalPort;
        public uint RemoteAddress;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddress;

        public uint LocalScopeId;
        public uint LocalPort;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] RemoteAddress;

        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }

    public static IReadOnlyList<WindowsTcpConnection> GetConnections()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows TCP Socket 关联仅支持 Windows。");

        List<WindowsTcpConnection> connections = new();
        ReadIpv4Table(connections);
        ReadIpv6Table(connections);
        return connections;
    }

    private static void ReadIpv4Table(List<WindowsTcpConnection> connections)
    {
        IntPtr buffer = GetTableBuffer(AfInet, out int bufferLength);
        if (buffer == IntPtr.Zero)
            return;

        try
        {
            int count = Marshal.ReadInt32(buffer);
            IntPtr rowPointer = IntPtr.Add(buffer, sizeof(uint));
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

            for (int i = 0; i < count; i++)
            {
                MibTcpRowOwnerPid row =
                    Marshal.PtrToStructure<MibTcpRowOwnerPid>(
                        IntPtr.Add(rowPointer, i * rowSize));

                IPAddress localAddress = new(BitConverter.GetBytes(row.LocalAddress));
                IPAddress remoteAddress = new(BitConverter.GetBytes(row.RemoteAddress));

                connections.Add(new WindowsTcpConnection(
                    localAddress,
                    DecodePort(row.LocalPort),
                    remoteAddress,
                    DecodePort(row.RemotePort),
                    row.State,
                    row.OwningPid));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static void ReadIpv6Table(List<WindowsTcpConnection> connections)
    {
        IntPtr buffer = GetTableBuffer(AfInet6, out int bufferLength);
        if (buffer == IntPtr.Zero)
            return;

        try
        {
            int count = Marshal.ReadInt32(buffer);
            IntPtr rowPointer = IntPtr.Add(buffer, sizeof(uint));
            int rowSize = Marshal.SizeOf<MibTcp6RowOwnerPid>();

            for (int i = 0; i < count; i++)
            {
                MibTcp6RowOwnerPid row =
                    Marshal.PtrToStructure<MibTcp6RowOwnerPid>(
                        IntPtr.Add(rowPointer, i * rowSize));

                IPAddress localAddress = new(row.LocalAddress, row.LocalScopeId);
                IPAddress remoteAddress = new(row.RemoteAddress, row.RemoteScopeId);

                connections.Add(new WindowsTcpConnection(
                    localAddress,
                    DecodePort(row.LocalPort),
                    remoteAddress,
                    DecodePort(row.RemotePort),
                    row.State,
                    row.OwningPid));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static IntPtr GetTableBuffer(int addressFamily, out int bufferLength)
    {
        bufferLength = 0;
        uint result = GetExtendedTcpTable(
            IntPtr.Zero,
            ref bufferLength,
            true,
            addressFamily,
            TcpTableOwnerPidAll,
            0);

        if (result == ErrorNoData || bufferLength == 0)
            return IntPtr.Zero;

        if (result != ErrorInsufficientBuffer && result != 0)
            throw new Win32Exception((int)result);

        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(bufferLength);
            int actualLength = bufferLength;

            result = GetExtendedTcpTable(
                buffer,
                ref actualLength,
                true,
                addressFamily,
                TcpTableOwnerPidAll,
                0);

            if (result == 0)
            {
                bufferLength = actualLength;
                return buffer;
            }

            Marshal.FreeHGlobal(buffer);

            if (result == ErrorNoData)
                return IntPtr.Zero;

            if (result != ErrorInsufficientBuffer)
                throw new Win32Exception((int)result);

            bufferLength = actualLength;
        }

        throw new InvalidOperationException("读取 Windows TCP 表时连接数量持续变化，请重试。");
    }

    private static int DecodePort(uint networkOrderPort)
    {
        ushort value = (ushort)(networkOrderPort & 0xFFFF);
        return ((value & 0xFF) << 8) | (value >> 8);
    }

    public static string GetStateName(uint state)
    {
        return state switch
        {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => $"UNKNOWN({state})"
        };
    }
}
