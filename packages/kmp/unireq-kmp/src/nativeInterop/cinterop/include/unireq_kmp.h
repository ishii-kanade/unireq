#ifndef UNIREQ_KMP_H
#define UNIREQ_KMP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { uint8_t _opaque; } UnireqKmpClient;
typedef struct { uint8_t _opaque; } UnireqKmpCancelToken;

typedef struct {
    uint64_t timeout_ms;
    int64_t connect_timeout_ms;
    int64_t read_timeout_ms;
    int64_t max_redirects;
    uint64_t max_response_body_bytes;
    const uint8_t *user_agent_ptr;
    size_t user_agent_len;
    uint8_t verifier_mode;
    const uint8_t *root_ca_pem_ptr;
    size_t root_ca_pem_len;
    const uint8_t *spki_pins_blob_ptr;
    size_t spki_pins_blob_len;
    const uint8_t *client_cert_pem_ptr;
    size_t client_cert_pem_len;
    const uint8_t *client_key_pem_ptr;
    size_t client_key_pem_len;
    uint8_t http_version_policy;
} UnireqKmpClientConfig;

typedef struct {
    UnireqKmpClient *client;
    uint8_t error_kind;
    uint8_t *error_reason_ptr;
    size_t error_reason_len;
} UnireqKmpClientResult;

typedef struct {
    const uint8_t *url_ptr;
    size_t url_len;
    uint8_t method;
    const uint8_t *headers_blob_ptr;
    size_t headers_blob_len;
    const uint8_t *body_ptr;
    size_t body_len;
    bool has_body;
    int64_t timeout_ms;
} UnireqKmpRequest;

typedef struct {
    uint8_t error_kind;
    uint16_t status;
    uint64_t limit_bytes;
    uint8_t *headers_blob_ptr;
    size_t headers_blob_len;
    uint8_t *body_ptr;
    size_t body_len;
    uint8_t *error_reason_ptr;
    size_t error_reason_len;
    uint8_t http_version;
} UnireqKmpResponse;

UnireqKmpClientResult *unireq_kmp_client_create(const UnireqKmpClientConfig *config);
void unireq_kmp_client_result_free(UnireqKmpClientResult *result);
uint64_t unireq_kmp_client_default_timeout_ms(const UnireqKmpClient *client);
void unireq_kmp_client_free(UnireqKmpClient *client);

UnireqKmpCancelToken *unireq_kmp_cancel_token_new(void);
void unireq_kmp_cancel_token_cancel(const UnireqKmpCancelToken *token);
bool unireq_kmp_cancel_token_is_cancelled(const UnireqKmpCancelToken *token);
void unireq_kmp_cancel_token_free(UnireqKmpCancelToken *token);

typedef struct {
    const uint8_t *event_ptr;
    size_t event_len;
    const uint8_t *data_ptr;
    size_t data_len;
    const uint8_t *id_ptr;
    size_t id_len;
    bool has_id;
    int64_t retry_ms;
} UnireqKmpSseEvent;

typedef bool (*UnireqKmpSseCallback)(
    void *user_data,
    const UnireqKmpSseEvent *event
);

UnireqKmpResponse *unireq_kmp_client_send(
    const UnireqKmpClient *client,
    const UnireqKmpRequest *request,
    const UnireqKmpCancelToken *cancel_token
);
UnireqKmpResponse *unireq_kmp_client_stream_sse(
    const UnireqKmpClient *client,
    const UnireqKmpRequest *request,
    int64_t idle_timeout_ms,
    const UnireqKmpCancelToken *cancel_token,
    UnireqKmpSseCallback on_event,
    void *user_data
);
void unireq_kmp_response_free(UnireqKmpResponse *resp);

#ifdef __cplusplus
}
#endif

#endif /* UNIREQ_KMP_H */
