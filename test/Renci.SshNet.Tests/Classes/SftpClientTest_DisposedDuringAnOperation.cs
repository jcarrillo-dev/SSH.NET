using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Connection;
using Renci.SshNet.Sftp;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// An operation of <see cref="SftpClient"/> during which another thread disposes the client: the operation goes on with
    /// the SFTP session that it started with, which fails as a disposed session does, and never with a
    /// <see cref="NullReferenceException"/> because the client let go of the session meanwhile, which would hide the cause.
    /// </summary>
    /// <remarks>
    /// The session is a mock that disposes the client in the first call of the operation, as another thread would, and
    /// then fails as the real one does once it is disposed.
    /// </remarks>
    [TestClass]
    public class SftpClientTest_DisposedDuringAnOperation
    {
        private SftpClient _client;
        private bool _isDisposed;

        [TestInitialize]
        public void Setup()
        {
            var sessionMock = new Mock<ISession>();
            var socketFactoryMock = new Mock<ISocketFactory>();
            var serviceFactoryMock = new Mock<IServiceFactory>();
            var sftpSessionMock = new Mock<ISftpSession>();
            var connectionInfo = new PasswordConnectionInfo("host", "user", "pwd");

            serviceFactoryMock.Setup(p => p.CreateSocketFactory()).Returns(socketFactoryMock.Object);
            serviceFactoryMock.Setup(p => p.CreateSession(It.IsAny<ConnectionInfo>(), socketFactoryMock.Object)).Returns(sessionMock.Object);
            serviceFactoryMock.Setup(p => p.CreateSftpResponseFactory()).Returns(new Mock<ISftpResponseFactory>().Object);
            serviceFactoryMock
                .Setup(p => p.CreateSftpSession(sessionMock.Object, It.IsAny<int>(), It.IsAny<Encoding>(), It.IsAny<ISftpResponseFactory>()))
                .Returns(sftpSessionMock.Object);

            sftpSessionMock.Setup(p => p.IsOpen).Returns(() => !_isDisposed);
            sftpSessionMock.Setup(p => p.Dispose()).Callback(() => _isDisposed = true);

            // The first call of an operation: the client is disposed meanwhile.
            sftpSessionMock.Setup(p => p.GetCanonicalPath(It.IsAny<string>())).Returns<string>(DisposeTheClient);
            sftpSessionMock.Setup(p => p.GetCanonicalPathAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .Returns<string, CancellationToken>((path, _) => Task.FromResult(DisposeTheClient(path)));

            // What follows fails as a disposed session does.
            sftpSessionMock.Setup(p => p.RequestMkDir(It.IsAny<string>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestRmDir(It.IsAny<string>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestRemove(It.IsAny<string>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestRename(It.IsAny<string>(), It.IsAny<string>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestSymLink(It.IsAny<string>(), It.IsAny<string>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestLStat(It.IsAny<string>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestStatVfs(It.IsAny<string>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestSetStat(It.IsAny<string>(), It.IsAny<SftpFileAttributes>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestOpenDir(It.IsAny<string>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestOpen(It.IsAny<string>(), It.IsAny<Flags>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestMkDirAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestRmDirAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestRemoveAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestRenameAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestLStatAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestStatVfsAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).Callback(ThrowIfDisposed);
            sftpSessionMock.Setup(p => p.RequestOpenAsync(It.IsAny<string>(), It.IsAny<Flags>(), It.IsAny<CancellationToken>())).Callback(ThrowIfDisposed);

            _client = new SftpClient(connectionInfo, false, serviceFactoryMock.Object);
            _client.Connect();
        }

        [TestCleanup]
        public void Cleanup()
        {
            _client.Dispose();
        }

        [TestMethod]
        [DataRow("CreateDirectory")]
        [DataRow("DeleteDirectory")]
        [DataRow("DeleteFile")]
        [DataRow("RenameFile")]
        [DataRow("SymbolicLink")]
        [DataRow("Get")]
        [DataRow("Exists")]
        [DataRow("GetStatus")]
        [DataRow("GetAttributes")]
        [DataRow("SetAttributes")]
        [DataRow("ListDirectory")]
        [DataRow("UploadFile")]
        public void Operation_ClientDisposedMeanwhile_FailsAsTheDisposedSessionDoes(string operation)
        {
            Action act = operation switch
            {
                "CreateDirectory" => () => _client.CreateDirectory("dir"),
                "DeleteDirectory" => () => _client.DeleteDirectory("dir"),
                "DeleteFile" => () => _client.DeleteFile("file"),
                "RenameFile" => () => _client.RenameFile("old", "new"),
                "SymbolicLink" => () => _client.SymbolicLink("path", "link"),
                "Get" => () => _client.Get("file"),
                "Exists" => () => _client.Exists("file"),
                "GetStatus" => () => _client.GetStatus("dir"),
                "GetAttributes" => () => _client.GetAttributes("file"),
                "SetAttributes" => () => _client.SetAttributes("file", new SftpFileAttributes(default, default, default, default, default, default, default)),
                "ListDirectory" => () => _client.ListDirectory("dir"),
                "UploadFile" => () => _client.UploadFile(new MemoryStream([1, 2, 3]), "file"),
                _ => throw new ArgumentOutOfRangeException(nameof(operation)),
            };

            _ = Assert.ThrowsExactly<ObjectDisposedException>(act);
        }

        [TestMethod]
        [DataRow("CreateDirectoryAsync")]
        [DataRow("DeleteDirectoryAsync")]
        [DataRow("DeleteFileAsync")]
        [DataRow("RenameFileAsync")]
        [DataRow("GetAsync")]
        [DataRow("ExistsAsync")]
        [DataRow("GetStatusAsync")]
        [DataRow("GetAttributesAsync")]
        [DataRow("UploadFileAsync")]
        public async Task OperationAsync_ClientDisposedMeanwhile_FailsAsTheDisposedSessionDoes(string operation)
        {
            Func<Task> act = operation switch
            {
                "CreateDirectoryAsync" => () => _client.CreateDirectoryAsync("dir"),
                "DeleteDirectoryAsync" => () => _client.DeleteDirectoryAsync("dir"),
                "DeleteFileAsync" => () => _client.DeleteFileAsync("file", CancellationToken.None),
                "RenameFileAsync" => () => _client.RenameFileAsync("old", "new", CancellationToken.None),
                "GetAsync" => () => _client.GetAsync("file", CancellationToken.None),
                "ExistsAsync" => () => _client.ExistsAsync("file"),
                "GetStatusAsync" => () => _client.GetStatusAsync("dir", CancellationToken.None),
                "GetAttributesAsync" => () => _client.GetAttributesAsync("file", CancellationToken.None),
                "UploadFileAsync" => () => _client.UploadFileAsync(new MemoryStream([1, 2, 3]), "file"),
                _ => throw new ArgumentOutOfRangeException(nameof(operation)),
            };

            _ = await Assert.ThrowsExactlyAsync<ObjectDisposedException>(act);
        }

        private string DisposeTheClient(string path)
        {
            _client.Dispose();
            return "/home/user/" + path;
        }

        private void ThrowIfDisposed()
        {
            ObjectDisposedException.ThrowIf(_isDisposed, typeof(SftpSession));
        }
    }
}
