using System;
using System.Collections.Generic;
using System.Linq;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes.Common
{
    /// <summary>
    /// <see cref="SensitiveArrays"/> clears the arrays themselves: the tests that watch what is cleared are told of each
    /// array before it is cleared, so they check the array afterwards too, and these check the mechanism on its own.
    /// </summary>
    [TestClass]
    public class SensitiveArraysTest
    {
        [TestCleanup]
        public void StopWatching()
        {
            SensitiveArrays.ClearingForTesting = null;
            SensitiveArrays.ClearingCharsForTesting = null;
        }

        [TestMethod]
        public void Dispose_ClearsEveryArrayThatItCreatedOrWasGiven()
        {
            byte[] allocated;
            byte[] copied;
            byte[] added;
            char[] characters;

            using (var sensitive = new SensitiveArrays())
            {
                allocated = sensitive.Allocate("allocated", 16);
                allocated.AsSpan().Fill(1);
                copied = sensitive.Copy("copied", [2, 2, 2, 2]);
                added = sensitive.Add("added", [3, 3, 3]);
                characters = sensitive.AllocateChars("characters", 5);
                characters.AsSpan().Fill('x');
            }

            Assert.AreEqual(-1, allocated.AsSpan().IndexOfAnyExcept((byte)0), "Dispose did not clear an array that it created.");
            Assert.AreEqual(-1, copied.AsSpan().IndexOfAnyExcept((byte)0), "Dispose did not clear a copy that it made.");
            Assert.AreEqual(-1, added.AsSpan().IndexOfAnyExcept((byte)0), "Dispose did not clear an array that it was given.");
            Assert.AreEqual(-1, characters.AsSpan().IndexOfAnyExcept('\0'), "Dispose did not clear an array of characters.");
        }

        [TestMethod]
        public void Clear_TellsTheTestsBeforeClearingAndClearsAfterwards()
        {
            var told = new List<(string Name, byte[] Content)>();
            var toldChars = new List<(string Name, char[] Content)>();
            SensitiveArrays.ClearingForTesting = (name, array) => told.Add((name, array.ToArray()));
            SensitiveArrays.ClearingCharsForTesting = (name, array) => toldChars.Add((name, array.ToArray()));
            byte[] bytes = [4, 5, 6];
            char[] chars = ['a', 'b'];

            SensitiveArrays.Clear("bytes", bytes);
            SensitiveArrays.Clear("chars", chars);

            Assert.IsTrue(told.Exists(t => t.Name == "bytes" && t.Content.SequenceEqual(new byte[] { 4, 5, 6 })), "The tests were not told of the array with what it held.");
            Assert.IsTrue(toldChars.Exists(t => t.Name == "chars" && new string(t.Content) == "ab"), "The tests were not told of the array of characters with what it held.");
            Assert.AreEqual(-1, bytes.AsSpan().IndexOfAnyExcept((byte)0), "Clear did not clear the array.");
            Assert.AreEqual(-1, chars.AsSpan().IndexOfAnyExcept('\0'), "Clear did not clear the array of characters.");
        }
    }
}
