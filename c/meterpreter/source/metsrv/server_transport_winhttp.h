#ifndef _METERPRETER_METSRV_TRANSPORT_WINHTTP
#define _METERPRETER_METSRV_TRANSPORT_WINHTTP

void transport_write_http_config(Transport* transport, Packet* packet, Tlv* configTlv);
Transport* transport_create_http(Packet* packet, Tlv* c2Tlv);
// Queue controls are serialized by inline dispatch and transport lifecycle operations.
BOOL async_http_response_queue_start(HttpTransportContext* ctx);
VOID async_http_response_queue_stop(HttpTransportContext* ctx, BOOL drain);
BOOL async_http_command_acquire(Remote* remote, HttpTransportContext** context);
VOID async_http_command_complete(HttpTransportContext* ctx);

#endif
