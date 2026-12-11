# coding=utf-8

import socket
import ssl
import sys
import unittest

if sys.version_info >= (3, 3):
    from unittest import mock
else:
    import mock


def create_meterpreter_context():
    with open("meterpreter.py", "rb") as file:
        # Read and patch out the Meterpreter socket connection logic side effect onwards
        source = file.read()
        source_without_socket_connection = source[
            0 : source.index(b"_try_to_fork = TRY_TO_FORK")
        ]

        context = {}
        exec(source_without_socket_connection, context, context)
    return context


class TcpTransportReconnectTest(unittest.TestCase):
    """
    The reverse_tcp_ssl stager hands the staged payload an already
    established SSL socket. When the session reconnects, the new connection
    has to be wrapped in SSL again, otherwise the handler never completes
    the handshake and the session cannot be re-established.
    """

    URL = "tcp://127.0.0.1:4444"

    def setUp(self):
        self.meterpreter_context = create_meterpreter_context()
        self.TcpTransport = self.meterpreter_context["TcpTransport"]

    def create_transport(self, sock):
        transport = self.TcpTransport(self.URL, sock)
        # The real cleanup waits on the old socket for the peer to close it
        transport._sock_cleanup = mock.Mock()
        return transport

    def test_reconnect_wraps_new_socket_in_ssl_when_original_was_ssl(self):
        transport = self.create_transport(mock.Mock(spec=ssl.SSLSocket))
        raw_socket = mock.Mock(spec=socket.socket)
        ssl_socket = mock.Mock(spec=ssl.SSLSocket)

        transport.deactivate()
        with mock.patch.object(
            socket, "socket", return_value=raw_socket
        ), mock.patch.object(ssl, "SSLContext", create=True) as ssl_context_class:
            ssl_context = ssl_context_class.return_value
            ssl_context.wrap_socket.return_value = ssl_socket
            self.assertTrue(transport._activate())

        raw_socket.connect.assert_called_once_with(("127.0.0.1", 4444))
        ssl_context.wrap_socket.assert_called_once_with(raw_socket)
        self.assertIs(transport.socket, ssl_socket)
        # Same trust model as the stager: the handler's certificate is self signed
        self.assertFalse(ssl_context.check_hostname)
        self.assertEqual(ssl_context.verify_mode, ssl.CERT_NONE)

    def test_reconnect_keeps_using_ssl_across_repeated_reconnects(self):
        transport = self.create_transport(mock.Mock(spec=ssl.SSLSocket))
        # A plain mock is not recognised as an SSL socket, so the second
        # reconnect only works if the transport remembered that it needs SSL
        wrapped_sockets = [mock.Mock(), mock.Mock()]

        with mock.patch.object(
            socket, "socket", return_value=mock.Mock(spec=socket.socket)
        ), mock.patch.object(ssl, "SSLContext", create=True) as ssl_context_class:
            ssl_context = ssl_context_class.return_value
            ssl_context.wrap_socket.side_effect = wrapped_sockets
            for expected_socket in wrapped_sockets:
                transport.deactivate()
                self.assertTrue(transport._activate())
                self.assertIs(transport.socket, expected_socket)

        self.assertEqual(ssl_context.wrap_socket.call_count, 2)

    def test_reconnect_uses_wrap_socket_when_ssl_context_is_unavailable(self):
        # Python < 2.7.9 has no ssl.SSLContext
        transport = self.create_transport(mock.Mock(spec=ssl.SSLSocket))
        raw_socket = mock.Mock(spec=socket.socket)
        ssl_socket = mock.Mock(spec=ssl.SSLSocket)

        transport.deactivate()
        with mock.patch.object(
            socket, "socket", return_value=raw_socket
        ), mock.patch.object(ssl, "SSLContext", None, create=True), mock.patch.object(
            ssl, "wrap_socket", create=True, return_value=ssl_socket
        ) as wrap_socket:
            self.assertTrue(transport._activate())

        wrap_socket.assert_called_once_with(raw_socket)
        self.assertIs(transport.socket, ssl_socket)

    def test_reconnect_works_when_ssl_context_has_no_check_hostname(self):
        # Python 3.3 has ssl.SSLContext but no check_hostname attribute
        transport = self.create_transport(mock.Mock(spec=ssl.SSLSocket))
        raw_socket = mock.Mock(spec=socket.socket)
        ssl_socket = mock.Mock(spec=ssl.SSLSocket)
        ssl_context = mock.Mock(spec_set=["verify_mode", "wrap_socket"])
        ssl_context.wrap_socket.return_value = ssl_socket

        transport.deactivate()
        with mock.patch.object(
            socket, "socket", return_value=raw_socket
        ), mock.patch.object(ssl, "SSLContext", create=True, return_value=ssl_context):
            self.assertTrue(transport._activate())

        self.assertEqual(ssl_context.verify_mode, ssl.CERT_NONE)
        ssl_context.wrap_socket.assert_called_once_with(raw_socket)
        self.assertIs(transport.socket, ssl_socket)

    def test_reconnect_closes_raw_socket_when_ssl_handshake_fails(self):
        transport = self.create_transport(mock.Mock(spec=ssl.SSLSocket))
        raw_socket = mock.Mock(spec=socket.socket)

        transport.deactivate()
        with mock.patch.object(
            socket, "socket", return_value=raw_socket
        ), mock.patch.object(ssl, "SSLContext", create=True) as ssl_context_class:
            ssl_context = ssl_context_class.return_value
            ssl_context.wrap_socket.side_effect = ssl.SSLError("handshake failed")
            with self.assertRaises(ssl.SSLError):
                transport._activate()

        raw_socket.close.assert_called_once_with()
        self.assertIsNone(transport.socket)

    def test_reconnect_does_not_use_ssl_when_original_was_plain_tcp(self):
        transport = self.create_transport(mock.Mock(spec=socket.socket))
        raw_socket = mock.Mock(spec=socket.socket)

        transport.deactivate()
        with mock.patch.object(
            socket, "socket", return_value=raw_socket
        ), mock.patch.object(ssl, "SSLContext", create=True) as ssl_context_class:
            self.assertTrue(transport._activate())

        self.assertFalse(ssl_context_class.called)
        self.assertIs(transport.socket, raw_socket)


if __name__ == "__main__":
    unittest.main()
