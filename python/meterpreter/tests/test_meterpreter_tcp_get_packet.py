# coding=utf-8

import select
import socket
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


class TcpTransportGetPacketTest(unittest.TestCase):
    def setUp(self):
        self.meterpreter_context = create_meterpreter_context()
        self.TcpTransport = self.meterpreter_context["TcpTransport"]

    def test_get_packet_retires_transport_when_remote_closed_the_connection(self):
        sock = mock.Mock(spec=socket.socket)
        # recv() returns an empty bytes object once the peer has closed the connection
        sock.recv.return_value = b""
        transport = self.TcpTransport("tcp://127.0.0.1:4444", sock)

        with mock.patch.object(select, "select", return_value=([sock], [], [])):
            self.assertIsNone(transport.get_packet())

        self.assertTrue(transport.request_retire)
        self.assertTrue(transport.should_retire)

    def test_get_packet_does_not_retire_transport_when_nothing_is_readable(self):
        sock = mock.Mock(spec=socket.socket)
        transport = self.TcpTransport("tcp://127.0.0.1:4444", sock)
        # Pretend we heard from the peer just now so the timeout has not expired
        transport.communication_last = self.meterpreter_context["time"].time()

        with mock.patch.object(select, "select", return_value=([], [], [])):
            transport.get_packet()

        self.assertFalse(transport.request_retire)
        self.assertFalse(transport.should_retire)


if __name__ == "__main__":
    unittest.main()
