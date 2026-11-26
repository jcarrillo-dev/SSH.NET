using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A request that was sent and whose wait is cancelled before it starts: the source of its answer is cancelled too,
    /// so that an answer that arrives afterwards finds it completed and whoever made it disposes it (for a read, the array
    /// of the pool with the data of a file). Before, the answer completed a source that nobody would ever read.
    /// </summary>
    [TestClass]
    public class SubsystemSessionTest_WaitOnHandleAsync_CancelledBeforeTheWait
    {
        [TestMethod]
        public void WaitOnHandleAsync_CancelsTheSourceOfTheAnswer()
        {
            var sessionMock = new Mock<ISession>();
            sessionMock.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            var subsystemSession = new SubsystemSessionStub(sessionMock.Object, "sftp", Timeout.Infinite);
            var tcs = new TaskCompletionSource<object>(TaskCreationOptions.RunContinuationsAsynchronously);

            var wait = subsystemSession.WaitOnHandleAsync(tcs, 1000, new CancellationToken(canceled: true));

            Assert.IsTrue(wait.IsCanceled);
            Assert.IsTrue(tcs.Task.IsCanceled, "The source of the answer was left for an answer that nobody will read.");
            Assert.IsFalse(tcs.TrySetResult(new object()), "A late answer could still complete the source.");
        }
    }
}
