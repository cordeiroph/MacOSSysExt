#ifndef SYSEXT_BRIDGE_H
#define SYSEXT_BRIDGE_H

#include <EndpointSecurity/EndpointSecurity.h>
#include <dispatch/dispatch.h>
#include <bsm/libbsm.h>
#include <stdint.h>
#include <stdlib.h>

#ifndef __cplusplus
#  include <stdbool.h>
#endif

#define ES_PATH_MAX 1024

// es_event_data_t carries all fields that may be populated for any event type.
// Fields not relevant to a given event type are zero / empty string.
typedef struct {
    int       event_type;               // pkg/monitor ESEventType int
    char      event_id[64];             // non-empty only for AUTH events
    char      process_path[ES_PATH_MAX];
    int       pid;

    // OPEN / UNLINK / RENAME / WRITE / EXEC target
    char      file_path[ES_PATH_MAX];
    char      dest_path[ES_PATH_MAX];   // RENAME destination
    int       open_flags;               // OPEN fflag

    // FORK
    int       child_pid;

    // EXIT
    int       exit_status;

    // AUTH-only: retained es_message_t* stored as uintptr_t.
    // Go holds this and passes it back to respond_event().
    uintptr_t auth_msg_ptr;
} es_event_data_t;

// All declarations use C linkage so that:
//   • CGo can call the API functions by their unmangled names.
//   • The Go-exported goHandleEvent symbol (C linkage by CGo convention)
//     matches the extern declaration used by bridge.cpp.
#ifdef __cplusplus
extern "C" {
#endif

// goHandleEvent is implemented in Go (sysext/sysext.go, //export goHandleEvent)
// and called from the ES handler block in bridge.cpp.
extern void goHandleEvent(es_event_data_t *data);

// create_es_client creates a new ES client whose handler block calls
// goHandleEvent for every subscribed event.
es_client_t *create_es_client(es_new_client_result_t *out_result);

// subscribe subscribes to proto ESEventType ints in types[0..count-1].
es_return_t subscribe(es_client_t *client, const int *types, int count);

// unsubscribe unsubscribes from proto ESEventType ints.
es_return_t unsubscribe(es_client_t *client, const int *types, int count);

// respond_event responds to the AUTH event identified by auth_msg_ptr
// (from es_event_data_t.auth_msg_ptr) and releases the retained message.
es_respond_result_t respond_event(es_client_t *client,
                                   uintptr_t    auth_msg_ptr,
                                   bool         allow);

// destroy_es_client unsubscribes all events and deletes the client.
void destroy_es_client(es_client_t *client);

#ifdef __cplusplus
} // extern "C"
#endif

#endif // SYSEXT_BRIDGE_H
