/*!
 * @file remote.h
 * @brief Declarations of functions and types that interact with a remote endpoint.
 */
#ifndef _METERPRETER_COMMON_REMOTE_H
#define _METERPRETER_COMMON_REMOTE_H

#include "common_thread.h"
#include "common_list.h"
#include "common_config.h"
#include "common_pivot_tree.h"

/*! @brief This is the size of the certificate hash that is validated (sha1) */
#define CERT_HASH_SIZE 20

typedef wchar_t CHARTYPE;
typedef CHARTYPE* STRTYPE;

// Forward declarations required to keep compilers happy.
typedef struct _Packet Packet;
typedef struct _Tlv Tlv;
typedef struct _PacketRequestCompletion PacketRequestCompletion;
typedef struct _Transport Transport;
typedef struct _SslLib SslLib;
typedef struct _Remote Remote;
typedef struct _TimeoutSettings TimeoutSettings;
typedef struct _HttpTransportContext HttpTransportContext;
typedef struct _HttpConnection HttpConnection;
typedef struct _PacketEncryptionContext PacketEncryptionContext;

typedef UINT_PTR(*PTransportGetHandle)(Transport* transport);
typedef void(*PTransportSetHandle)(Transport* transport, UINT_PTR handle);
typedef void(*PTransportReset)(Transport* transport, BOOL shuttingDown);
typedef DWORD(*PTransportInit)(Transport* transport);
typedef DWORD(*PTransportDeinit)(Transport* transport);
typedef void(*PTransportDestroy)(Transport* transport);
typedef DWORD(*PTransportGetMigrateContext)(Transport* transport, DWORD targetProcessId, HANDLE targetProcessHandle, LPDWORD contextSize, LPBYTE* contextBuffer);
typedef void(*PWriteConfig)(Transport* transport, Packet* configPacket);
typedef Transport*(*PTransportCreate)(Remote* remote, Packet* packet, Tlv* c2Tlv);
typedef void(*PTransportRemove)(Remote* remote, Transport* oldTransport);
typedef void(*PConfigCreate)(Remote* remote, LPBYTE uuid, MetsrvConfig** config, LPDWORD size);

typedef DWORD(*PServerDispatch)(Remote* remote, THREAD* dispatchThread);
typedef DWORD(*PPacketTransmit)(Remote* remote, LPBYTE rawPacket, DWORD rawPacketLength);

typedef HANDLE(*PCreateHttpRequest)(HttpTransportContext* ctx, BOOL isGet, const char* direction);
typedef BOOL(*PSendHttpRequest)(HttpTransportContext* ctx, HANDLE hReq, HttpConnection* conn, LPVOID buffer, DWORD size);
typedef BOOL(*PCloseRequest)(HANDLE hReq);
typedef DWORD(*PValidateResponse)(HANDLE hReq, HttpTransportContext* ctx, LPDWORD contentLength);
typedef BOOL(*PReceiveResponse)(HANDLE hReq);
typedef BOOL(*PReadResponse)(HANDLE hReq, LPVOID buffer, DWORD bytesToRead, LPDWORD bytesRead);

typedef struct _TimeoutSettings
{
	/*! @ brief The total number of seconds to wait for a new packet before killing off the session. */
	int comms;
	/*! @ brief The total number of seconds to keep retrying for before a new session is established. */
	UINT retry_total;
	/*! @ brief The number of seconds to wait between reconnects. */
	UINT retry_wait;
} TimeoutSettings;

typedef struct _TcpTransportContext
{
	SOCKET fd;                            ///! Remote socket file descriptor.
	SOCKET listen;                        ///! Listen socket descriptor, if any.
} TcpTransportContext;

typedef struct _NamedPipeTransportContext
{
	STRTYPE pipe_name;                    ///! Name of the pipe in '\\<server>\<name>' format
	HANDLE pipe;                          ///! Reference to the named pipe handle.
	LOCK* write_lock;                     ///! Reference to the thread write lock.
} NamedPipeTransportContext;

typedef struct _HttpRequestOptions
{
	STRTYPE* uris;                        ///! Request URIs (base, or profile candidates); one chosen at random per request.
	UINT uri_count;                       ///! Number of entries in uris.
	STRTYPE ua;
	STRTYPE headers;                      ///! Custom headers, including accept types or referrer if required.
	PBYTE payload_prefix;                 ///! Bytes to prepend to outgoing payloads.
	UINT payload_prefix_size;             ///! Size of the payload prefix
	PBYTE payload_suffix;                 ///! Bytes to append to outgoing payloads.
	UINT payload_suffix_size;             ///! Size of the payload suffix
	UINT payload_prefix_skip;             ///! Size of the incoming prefix to ignore
	UINT payload_suffix_skip;             ///! Size of the incoming suffix to ignore
	UINT encode_flags_inbound;            ///! Flags to indicate how server->client (response) bodies are encoded.
	UINT encode_flags_outbound;           ///! Flags to indicate how client->server (request) bodies are encoded.
	UINT encode_flags_uuid;               ///! Flags to indicate how the UUID is encoded before placement.
	STRTYPE uuid_prefix;                  ///! String to prepend to the (encoded) UUID before placement.
	STRTYPE uuid_suffix;                  ///! String to append to the (encoded) UUID after placement.
	STRTYPE uuid_get;                     ///! The name of the GET/query string parameter to put the UUID in (optional).
	STRTYPE uuid_cookie;                  ///! The name of the cookie to put the UUID in (optional).
	STRTYPE uuid_header;                  ///! The name of the HTTP Header to put the UUID in (optional).
} HttpRequestOptions;

typedef struct _HttpConnection
{
	HANDLE internet;
	HANDLE connection;
	HttpRequestOptions options;
} HttpConnection;

typedef struct _HttpTransportContext
{
	BOOL ssl;                             ///! Flag indicating whether the connection uses SSL.
	HttpConnection get_connection;        ///! connection data for GET requests.
	HttpConnection post_connection;       ///! connection data for POST requests.
	unsigned char* cert_hash;             ///! Pointer to the 20-byte certificate hash to validate.

	CSTRTYPE url;                         ///! Pointer to the URL stored with the transport.
	STRTYPE uuid;                         ///! UUID to use for the HTTP connection
	STRTYPE proxy;                        ///! Proxy details.
	STRTYPE proxy_user;                   ///! Proxy username.
	STRTYPE proxy_pass;                   ///! Proxy password.

	HttpRequestOptions default_options;   ///! default request options

	BOOL proxy_configured;                ///! Indication of whether the proxy has been configured.
	LPVOID proxy_for_url;                 ///! Pointer to the proxy for the current url (if required).

	BOOL move_to_wininet;                 ///! If set, winhttp is busted, and we need to move to wininet.

	BOOL async_mode;                      ///! Flag indicating whether async mode is enabled.
	UINT async_poll_interval;             ///! Seconds between poll check-ins in async mode.
	UINT async_poll_jitter;               ///! Jitter percentage (0-99) applied to poll interval.
	UINT async_work_start;                ///! Business hours start hour (0-23).
	UINT async_work_end;                  ///! Business hours end hour (0-23).
	UINT async_work_days;                 ///! Bitmask of active days (bit0=Sun..bit6=Sat).
	BOOL async_lease_active;              ///! Whether a controller-owned rapid-poll lease is active.
	UINT async_lease_ttl;                 ///! Lease renewal timeout in seconds.
	DWORD async_lease_deadline_ticks;     ///! Monotonic lease expiry deadline.
	HANDLE async_wake_event;              ///! Event signaled to interrupt async sleep early.
	LIST* async_response_queue;           ///! Completed response packets waiting to be transmitted.
	EVENT* async_response_wake_event;     ///! Event signaled when a completed response is queued.
	THREAD* async_response_thread;        ///! Sole owner of HTTP response POST operations in async mode.
	LOCK* async_response_send_lock;       ///! Serializes retained replies with synchronous response sends.
	BOOL async_response_worker_running;  ///! Whether the response thread can still use the queue.
	BOOL async_response_draining;        ///! Deliver replies retained by an explicit async disable request.
	BOOL async_response_queueing;         ///! Whether HTTP responses must be queued for the response worker.
	DWORD async_response_count;          ///! Responses owned by the queue or its worker.
	DWORD async_response_bytes;          ///! Encoded bytes owned by the queue or its worker.
	BOOL async_response_stopping;         ///! Reject new work while the transport is deinitialised.
	BOOL async_response_destroying;       ///! Release the context after its last admitted command completes.
	LONG async_active_commands;           ///! Command references protected by the response queue lock.

	PCreateHttpRequest create_req;        ///! WinHTTP/WinINET specific request creation.
	PSendHttpRequest send_req;            ///! WinHTTP/WinINET specifc request sending.
	PCloseRequest close_req;              ///! WinHTTP/WinINET specifc request closing.
	PValidateResponse validate_response;  ///! WinHTTP/WinINET specific response validation.
	PReceiveResponse receive_response;    ///! WinHttp/WinINET specific response data reception.
	PReadResponse read_response;          ///! WinHttp/WinINET specific response data reading.
} HttpTransportContext;

typedef struct _Transport
{
	DWORD type;                           ///! The type of transport in use.
	PTransportGetHandle get_handle;       ///! Function to get the socket/handle from the transport.
	PTransportSetHandle set_handle;       ///! Function to set the socket/handle on the transport.
	PTransportReset transport_reset;      ///! Function to reset/clean the transport ready for restarting.
	PTransportInit transport_init;        ///! Initialises the transport.
	PTransportDeinit transport_deinit;    ///! Deinitialises the transport.
	PTransportDestroy transport_destroy;  ///! Destroy the transport.
	PServerDispatch server_dispatch;      ///! Transport dispatch function.
	PPacketTransmit packet_transmit;      ///! Transmits a packet over the transport.
	PTransportGetMigrateContext get_migrate_context; ///! Creates a migrate context that is transport-specific.
	PWriteConfig write_config;            ///! Write the transport configuration.
	STRTYPE url;                          ///! Full URL describing the comms in use.
	VOID* ctx;                            ///! Pointer to the type-specific transport context;
	TimeoutSettings timeouts;             ///! Container for the timeout settings.
	int comms_last_packet;                ///! Unix timestamp of the last packet received.
	struct _Transport* next_transport;    ///! Pointer to the next transport in the list.
	struct _Transport* prev_transport;    ///! Pointer to the previous transport in the list.
} Transport;

/*!
 * @brief Remote context allocation.
 * @details Wraps the initialized file descriptor for extension purposes.
 *          A \c Remote is effectively a pointer to a remote client context
 *          which contains magic pixie dust that identifies the connection
 *          along with a way to interact with it.
 * @remark The `Original` and `Current` members are used to allow for
 *         functionality such as `rev2self` and reverting back to the initial
 *         desktop stations/desktops.
 */
typedef struct _Remote
{
	PConfigCreate config_create;          ///! Pointer to the function that will create a configuration block from the curren setup.

	Transport* transport;                 ///! Pointer to the currently used transport mechanism in a circular list of transports
	Transport* next_transport;            ///! Set externally when transports are requested to be changed.
	DWORD next_transport_wait;            ///! Number of seconds to wait before going to the next transport (used for sleeping).

	LOCK* lock;                           ///! General transport usage lock (used by SSL, and desktop stuff too).

	BYTE uuid[UUID_SIZE];                 ///! payload UUID
	BYTE session_guid[sizeof(GUID)];      ///! GUID of the current session

	HANDLE server_thread;                 ///! Handle to the current server thread.
	HANDLE server_token;                  ///! Handle to the current server security token.
	HANDLE thread_token;                  ///! Handle to the current thread security token.

	DWORD orig_sess_id;                   ///! ID of the original Meterpreter session.
	DWORD curr_sess_id;                   ///! ID of the currently active session.
	char* orig_station_name;              ///! Original station name.
	char* curr_station_name;              ///! Name of the current station.

	char* orig_desktop_name;              ///! Original desktop name.
	char* curr_desktop_name;              ///! Name of the current desktop.

	PTransportCreate trans_create;        ///! Helper to create transports from configuration.
	PTransportRemove trans_remove;        ///! Helper to remove transports from the current session.

	int sess_expiry_time;                 ///! Number of seconds that the session runs for.
	int sess_expiry_end;                  ///! Unix timestamp for when the server should shut down.
	int sess_start_time;                  ///! Unix timestamp representing the session startup time.

	PivotTree* pivot_sessions;            ///! Collection of active Meterpreter session pivots.
	PivotTree* pivot_listeners;           ///! Collection of active Meterpreter pivot listeners.

	PacketEncryptionContext* enc_ctx;     ///! Reference to the packet encryption context.
} Remote;

#endif
