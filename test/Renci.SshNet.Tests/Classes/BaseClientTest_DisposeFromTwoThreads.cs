using System;
using System.Threading;

using Microsoft.Extensions.Logging;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// A client that two threads dispose at the same time is disposed once, and neither call fails: the second one
    /// neither finds the client half disposed (and fails with <see cref="ObjectDisposedException"/> when it disconnects
    /// it) nor disposes it again.
    /// </summary>
    [TestClass]
    public class BaseClientTest_DisposeFromTwoThreads
    {
        private const string DisposingMessage = "Disposing client.";

        private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void Dispose_WhileAnotherThreadDisposesIt_DisposesItOnceWithoutFailing(bool isSftpClient)
        {
            // The first dispose stops where it starts (when it logs that it disposes the client), and the second runs then.
            using var firstStarted = new ManualResetEventSlim();
            using var releaseFirst = new ManualResetEventSlim();
            var loggerFactory = new HoldingLoggerFactory(firstStarted, releaseFirst);
            var connectionInfo = new ConnectionInfo("localhost", 22, "user", new NoneAuthenticationMethod("user")) { LoggerFactory = loggerFactory };
            BaseClient client = isSftpClient ? new SftpClient(connectionInfo) : new SshClient(connectionInfo);

            Exception firstFailure = null;
            var first = new Thread(() =>
            {
                try
                {
                    client.Dispose();
                }
                catch (Exception ex)
                {
                    firstFailure = ex;
                }
            });
            first.Start();

            Exception secondFailure = null;
            try
            {
                Assert.IsTrue(firstStarted.Wait(Bound), "The first dispose did not start.");

                try
                {
                    client.Dispose();
                }
                catch (Exception ex)
                {
                    secondFailure = ex;
                }
            }
            finally
            {
                releaseFirst.Set();
                Assert.IsTrue(first.Join(Bound), "The first dispose did not end.");
            }

            Assert.IsNull(firstFailure, $"The first dispose failed: {firstFailure}");
            Assert.IsNull(secondFailure, $"The second dispose failed: {secondFailure}");
            Assert.AreEqual(1, loggerFactory.DisposingCount, "The client was disposed more than once.");
        }

        // The second dispose returns without waiting for the first, which stops where it starts; once the first ends, the
        // client is disposed for the thread of the second too (its members fail with ObjectDisposedException). Until then
        // it is not: the second does not wait.
        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void Dispose_WhileAnotherThreadDisposesIt_ReturnsAndTheClientIsDisposedWhenTheFirstEnds(bool isSftpClient)
        {
            using var firstStarted = new ManualResetEventSlim();
            using var releaseFirst = new ManualResetEventSlim();
            var loggerFactory = new HoldingLoggerFactory(firstStarted, releaseFirst);
            var connectionInfo = new ConnectionInfo("localhost", 22, "user", new NoneAuthenticationMethod("user")) { LoggerFactory = loggerFactory };
            BaseClient client = isSftpClient ? new SftpClient(connectionInfo) : new SshClient(connectionInfo);

            Exception firstFailure = null;
            var first = new Thread(() =>
            {
                try
                {
                    client.Dispose();
                }
                catch (Exception ex)
                {
                    firstFailure = ex;
                }
            });
            first.Start();

            var isSecondReturned = false;
            Exception secondFailure = null;
            try
            {
                Assert.IsTrue(firstStarted.Wait(Bound), "The first dispose did not start.");

                // The second dispose runs on another thread: if it waited for the first, which is held until it is
                // released below, it would not return within the bound.
                var second = new Thread(() =>
                {
                    try
                    {
                        client.Dispose();
                    }
                    catch (Exception ex)
                    {
                        secondFailure = ex;
                    }
                });
                second.Start();
                isSecondReturned = second.Join(Bound);
            }
            finally
            {
                releaseFirst.Set();
                Assert.IsTrue(first.Join(Bound), "The first dispose did not end.");
            }

            Assert.IsTrue(isSecondReturned, "The second dispose waited for the first.");
            Assert.IsNull(secondFailure, $"The second dispose failed: {secondFailure}");
            Assert.IsNull(firstFailure, $"The first dispose failed: {firstFailure}");
            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => client.ConnectionInfo, "The client is not disposed once the first dispose ended.");
            _ = Assert.ThrowsExactly<ObjectDisposedException>(() => client.IsConnected, "The client is not disposed once the first dispose ended.");
        }

        // Loggers that stop the first dispose of the client where it starts, until it is released.
        private sealed class HoldingLoggerFactory(ManualResetEventSlim firstStarted, ManualResetEventSlim releaseFirst) : ILoggerFactory
        {
            private int _disposingCount;

            public int DisposingCount
            {
                get { return Volatile.Read(ref _disposingCount); }
            }

            public void AddProvider(ILoggerProvider provider)
            {
            }

            public ILogger CreateLogger(string categoryName)
            {
                return new HoldingLogger(this);
            }

            public void Dispose()
            {
            }

            private void OnLogged(string message)
            {
                if (message == DisposingMessage && Interlocked.Increment(ref _disposingCount) == 1)
                {
                    firstStarted.Set();
                    _ = releaseFirst.Wait(Bound);
                }
            }

            private sealed class HoldingLogger(HoldingLoggerFactory factory) : ILogger
            {
                public IDisposable BeginScope<TState>(TState state)
                {
                    return null;
                }

                public bool IsEnabled(LogLevel logLevel)
                {
                    return true;
                }

                public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception exception, Func<TState, Exception, string> formatter)
                {
                    factory.OnLogged(formatter(state, exception));
                }
            }
        }
    }
}
