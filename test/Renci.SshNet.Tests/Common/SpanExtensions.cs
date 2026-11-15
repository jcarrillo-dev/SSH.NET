#if NETFRAMEWORK
using System;

namespace Renci.SshNet.Tests
{
    /// <summary>
    /// The span searches that the tests use and .NET Framework does not have.
    /// </summary>
    internal static class SpanExtensions
    {
        public static int IndexOfAnyExcept<T>(this Span<T> span, T value)
            where T : IEquatable<T>
        {
            for (var i = 0; i < span.Length; i++)
            {
                if (!span[i].Equals(value))
                {
                    return i;
                }
            }

            return -1;
        }

        public static int Count<T>(this Span<T> span, T value)
            where T : IEquatable<T>
        {
            var count = 0;

            foreach (var item in span)
            {
                if (item.Equals(value))
                {
                    count++;
                }
            }

            return count;
        }
    }
}
#endif
