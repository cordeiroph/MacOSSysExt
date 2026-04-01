#include "bridge.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <vector>

// ─── Event-type mapping ───────────────────────────────────────────────────────

// Sentinel returned by proto_to_es for unknown/unsupported proto values.
// ES_EVENT_TYPE_LAST is the SDK-provided out-of-range sentinel.
static constexpr es_event_type_t kInvalidEventType = ES_EVENT_TYPE_LAST;

static es_event_type_t proto_to_es(int p) noexcept
{
    switch (p) {
        case  1: return ES_EVENT_TYPE_NOTIFY_OPEN;
        case  2: return ES_EVENT_TYPE_AUTH_OPEN;
        case  3: return ES_EVENT_TYPE_NOTIFY_EXEC;
        case  4: return ES_EVENT_TYPE_AUTH_EXEC;
        case  5: return ES_EVENT_TYPE_NOTIFY_FORK;
        case  6: return ES_EVENT_TYPE_NOTIFY_EXIT;
        case  7: return ES_EVENT_TYPE_AUTH_UNLINK;
        case  8: return ES_EVENT_TYPE_NOTIFY_UNLINK;
        case  9: return ES_EVENT_TYPE_AUTH_RENAME;
        case 10: return ES_EVENT_TYPE_NOTIFY_RENAME;
        case 11: return ES_EVENT_TYPE_NOTIFY_WRITE;
        default: return kInvalidEventType;
    }
}

static int es_to_proto(es_event_type_t et) noexcept
{
    switch (et) {
        case ES_EVENT_TYPE_NOTIFY_OPEN:   return  1;
        case ES_EVENT_TYPE_AUTH_OPEN:     return  2;
        case ES_EVENT_TYPE_NOTIFY_EXEC:   return  3;
        case ES_EVENT_TYPE_AUTH_EXEC:     return  4;
        case ES_EVENT_TYPE_NOTIFY_FORK:   return  5;
        case ES_EVENT_TYPE_NOTIFY_EXIT:   return  6;
        case ES_EVENT_TYPE_AUTH_UNLINK:   return  7;
        case ES_EVENT_TYPE_NOTIFY_UNLINK: return  8;
        case ES_EVENT_TYPE_AUTH_RENAME:   return  9;
        case ES_EVENT_TYPE_NOTIFY_RENAME: return 10;
        case ES_EVENT_TYPE_NOTIFY_WRITE:  return 11;
        default:                          return  0;
    }
}

static bool is_auth(es_event_type_t et) noexcept
{
    switch (et) {
        case ES_EVENT_TYPE_AUTH_OPEN:
        case ES_EVENT_TYPE_AUTH_EXEC:
        case ES_EVENT_TYPE_AUTH_UNLINK:
        case ES_EVENT_TYPE_AUTH_RENAME:
            return true;
        default:
            return false;
    }
}

// ─── Data extraction ──────────────────────────────────────────────────────────

static std::atomic<uint64_t> auth_counter{0};

static void fill_data(es_event_data_t &d, const es_message_t *msg) noexcept
{
    d = {};  // zero-initialise all fields

    d.event_type = es_to_proto(msg->event_type);
    d.pid        = static_cast<int>(audit_token_to_pid(msg->process->audit_token));

    if (msg->process && msg->process->executable &&
        msg->process->executable->path.data)
    {
        strlcpy(d.process_path,
                msg->process->executable->path.data,
                ES_PATH_MAX);
    }

    // For AUTH events: retain the message and assign a monotonic ID so the
    // Go layer can correlate the later AuthDecision with the stored pointer.
    if (is_auth(msg->event_type)) {
        const uint64_t id = auth_counter.fetch_add(1, std::memory_order_relaxed);
        std::snprintf(d.event_id, sizeof(d.event_id), "auth-%llu",
                      static_cast<unsigned long long>(id));
        es_retain_message(msg);
        d.auth_msg_ptr = reinterpret_cast<uintptr_t>(msg);
    }

    switch (msg->event_type) {

        case ES_EVENT_TYPE_NOTIFY_OPEN:
        case ES_EVENT_TYPE_AUTH_OPEN:
            if (msg->event.open.file && msg->event.open.file->path.data)
                strlcpy(d.file_path, msg->event.open.file->path.data, ES_PATH_MAX);
            d.open_flags = static_cast<int>(msg->event.open.fflag);
            break;

        case ES_EVENT_TYPE_NOTIFY_EXEC:
        case ES_EVENT_TYPE_AUTH_EXEC:
            if (msg->event.exec.target &&
                msg->event.exec.target->executable &&
                msg->event.exec.target->executable->path.data)
            {
                strlcpy(d.file_path,
                        msg->event.exec.target->executable->path.data,
                        ES_PATH_MAX);
            }
            break;

        case ES_EVENT_TYPE_NOTIFY_FORK:
            if (msg->event.fork.child)
                d.child_pid = static_cast<int>(
                    audit_token_to_pid(msg->event.fork.child->audit_token));
            break;

        case ES_EVENT_TYPE_NOTIFY_EXIT:
            d.exit_status = msg->event.exit.stat;
            break;

        case ES_EVENT_TYPE_NOTIFY_UNLINK:
        case ES_EVENT_TYPE_AUTH_UNLINK:
            if (msg->event.unlink.target && msg->event.unlink.target->path.data)
                strlcpy(d.file_path,
                        msg->event.unlink.target->path.data,
                        ES_PATH_MAX);
            break;

        case ES_EVENT_TYPE_NOTIFY_RENAME:
        case ES_EVENT_TYPE_AUTH_RENAME:
            if (msg->event.rename.source && msg->event.rename.source->path.data)
                strlcpy(d.file_path,
                        msg->event.rename.source->path.data,
                        ES_PATH_MAX);

            if (msg->event.rename.destination_type ==
                ES_DESTINATION_TYPE_EXISTING_FILE)
            {
                const es_file_t *dst =
                    msg->event.rename.destination.existing_file;
                if (dst && dst->path.data)
                    strlcpy(d.dest_path, dst->path.data, ES_PATH_MAX);
            } else {
                const es_file_t        *dir = msg->event.rename.destination.new_path.dir;
                const es_string_token_t &fn = msg->event.rename.destination.new_path.filename;
                if (dir && dir->path.data && fn.data)
                    std::snprintf(d.dest_path, ES_PATH_MAX, "%s/%s",
                                  dir->path.data, fn.data);
            }
            break;

        case ES_EVENT_TYPE_NOTIFY_WRITE:
            if (msg->event.write.target && msg->event.write.target->path.data)
                strlcpy(d.file_path,
                        msg->event.write.target->path.data,
                        ES_PATH_MAX);
            break;

        default:
            break;
    }
}

// ─── Public API (extern "C" via bridge.h inclusion) ──────────────────────────

es_client_t *create_es_client(es_new_client_result_t *out_result)
{
    es_client_t *client = nullptr;

    const es_new_client_result_t result =
        es_new_client(&client, ^(es_client_t * /*c*/, const es_message_t *msg) {
            es_event_data_t data;
            fill_data(data, msg);
            goHandleEvent(&data);
        });

    *out_result = result;
    if (result != ES_NEW_CLIENT_RESULT_SUCCESS)
        return nullptr;
    return client;
}

es_return_t subscribe(es_client_t *client, const int *types, int count)
{
    if (count <= 0) return ES_RETURN_SUCCESS;

    std::vector<es_event_type_t> et;
    et.reserve(static_cast<std::size_t>(count));

    for (int i = 0; i < count; ++i) {
        const es_event_type_t v = proto_to_es(types[i]);
        if (v != kInvalidEventType)
            et.push_back(v);
    }

    if (et.empty()) return ES_RETURN_SUCCESS;
    return es_subscribe(client, et.data(), static_cast<uint32_t>(et.size()));
}

es_return_t unsubscribe(es_client_t *client, const int *types, int count)
{
    if (count <= 0) return ES_RETURN_SUCCESS;

    std::vector<es_event_type_t> et;
    et.reserve(static_cast<std::size_t>(count));

    for (int i = 0; i < count; ++i) {
        const es_event_type_t v = proto_to_es(types[i]);
        if (v != kInvalidEventType)
            et.push_back(v);
    }

    if (et.empty()) return ES_RETURN_SUCCESS;
    return es_unsubscribe(client, et.data(), static_cast<uint32_t>(et.size()));
}

es_respond_result_t respond_event(es_client_t *client,
                                   uintptr_t    auth_msg_ptr,
                                   bool         allow)
{
    const es_message_t *msg = reinterpret_cast<const es_message_t *>(auth_msg_ptr);

    es_respond_result_t result;
    if (msg->event_type == ES_EVENT_TYPE_AUTH_OPEN) {
        // AUTH_OPEN uses a flag-based response: 0 flags = deny all access.
        const int32_t flags = allow ? msg->event.open.fflag : 0;
        result = es_respond_flags_result(client, msg, flags, /*cache=*/false);
    } else {
        const es_auth_result_t ar =
            allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY;
        result = es_respond_auth_result(client, msg, ar, /*cache=*/false);
    }

    es_release_message(msg);
    return result;
}

void destroy_es_client(es_client_t *client)
{
    if (client) {
        es_unsubscribe_all(client);
        es_delete_client(client);
    }
}
