#if NET
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Common
{
    /// <summary>
    /// Counts the copies of some bytes in the readable memory of the test process, through <c>/proc/self/mem</c> (Linux):
    /// for what must not be left anywhere once it was cleared, also in arrays that the code under test created and
    /// abandoned, which nothing else can see.
    /// </summary>
    /// <remarks>
    /// The bytes to look for are kept masked (<see cref="Mask(Span{byte})"/>), so that the pattern is not found itself.
    /// </remarks>
    internal static class ProcessMemory
    {
        private const byte MaskByte = 0x5a;

        // The mappings of the kernel that cannot be read through /proc/self/mem.
        private static readonly string[] Unreadable = ["[vvar]", "[vvar_vclock]", "[vsyscall]"];

        // Created once, before a test holds the collector off (SkipUnlessLinux comes first): a large array created while
        // it is held off may end that.
        private static readonly byte[] Buffer = PinnedArrayPool.Allocate(1024 * 1024);

        public static void SkipUnlessLinux()
        {
            if (!OperatingSystem.IsLinux())
            {
                Assert.Inconclusive("The memory of the process is read through /proc/self/mem.");
            }

            // The buffer exists from here on.
            Assert.AreEqual(1024 * 1024, Buffer.Length);
        }

        /// <summary>
        /// Masks the bytes in place: a pinned array written by the test is masked before anything else copies it.
        /// </summary>
        public static void Mask(Span<byte> bytes)
        {
            for (var i = 0; i < bytes.Length; i++)
            {
                bytes[i] ^= MaskByte;
            }
        }

        /// <summary>
        /// Counts the copies of the bytes that <paramref name="masked"/> holds masked.
        /// </summary>
        public static int CountCopies(byte[] masked)
        {
            var buffer = Buffer;
            var copies = 0;
            var first = (byte)(masked[0] ^ MaskByte);

            try
            {
                using (var memory = File.OpenHandle("/proc/self/mem", FileMode.Open, FileAccess.Read))
                {
                    foreach (var (start, end) in ReadableRegions())
                    {
                        for (var position = start; position < end; position += buffer.Length - masked.Length)
                        {
                            int read;

                            try
                            {
                                read = RandomAccess.Read(memory, buffer.AsSpan(0, (int)Math.Min(buffer.Length, end - position)), position);
                            }
                            catch (IOException)
                            {
                                // A region that cannot be read.
                                break;
                            }

                            copies += CountIn(buffer.AsSpan(0, read), masked, first);

                            if (read < buffer.Length)
                            {
                                break;
                            }
                        }
                    }
                }
            }
            finally
            {
                buffer.AsSpan().Clear();
            }

            return copies;
        }

        private static int CountIn(ReadOnlySpan<byte> chunk, byte[] masked, byte first)
        {
            var copies = 0;
            var offset = 0;

            while (true)
            {
                var index = chunk.Slice(offset).IndexOf(first);

                if (index < 0 || offset + index + masked.Length > chunk.Length)
                {
                    return copies;
                }

                var candidate = chunk.Slice(offset + index, masked.Length);
                var isMatch = true;

                for (var i = 1; i < masked.Length && isMatch; i++)
                {
                    isMatch = (byte)(candidate[i] ^ MaskByte) == masked[i];
                }

                if (isMatch)
                {
                    copies++;
                }

                offset += index + 1;
            }
        }

        private static List<(long Start, long End)> ReadableRegions()
        {
            var regions = new List<(long Start, long End)>();

            foreach (var line in File.ReadAllLines("/proc/self/maps"))
            {
                var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);

                if (fields[1][0] != 'r' || (fields.Length > 5 && Array.Exists(Unreadable, name => string.Equals(name, fields[5], StringComparison.Ordinal))))
                {
                    continue;
                }

                var range = fields[0].Split('-');
                regions.Add((long.Parse(range[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture), long.Parse(range[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture)));
            }

            return regions;
        }
    }
}
#endif
