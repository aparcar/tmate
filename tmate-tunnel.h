#ifndef TMATE_TUNNEL_H
#define TMATE_TUNNEL_H

#include <sys/types.h>
#include <event.h>

#include "compat/queue.h"

/* Forward declarations */
struct tmate_session;

/*
 * Protocol-based forwarding: the tmate server relays SSH client
 * direct-tcpip requests (e.g. ssh -L) to the tmate host via msgpack.
 * The host opens a local TCP connection and shuttles data back through
 * the protocol.
 */
struct forwarded_conn {
	TAILQ_ENTRY(forwarded_conn) entry;

	int forward_id;		/* assigned by server */
	int local_fd;		/* TCP connection to dest_host:dest_port */
	struct event *ev_read;	/* fires when local_fd has data */

	struct tmate_session *session;
};
TAILQ_HEAD(forwarded_conns, forwarded_conn);

/* Called from tmate-decoder.c */
void tmate_handle_forward_open(struct tmate_session *session,
			       int forward_id, const char *dest_host,
			       int dest_port);
void tmate_handle_forward_data(struct tmate_session *session,
			       int forward_id, const char *data, size_t len);
void tmate_handle_forward_close(struct tmate_session *session,
				int forward_id);

/* Called from tmate-encoder.c / tunnel code */
void tmate_forward_opened(int forward_id, int status);
void tmate_forward_data(int forward_id, const char *data, size_t len);
void tmate_forward_close(int forward_id);

/* Cleanup all forwarded connections */
void tmate_forwarded_conns_stop(struct tmate_session *session);

#endif /* TMATE_TUNNEL_H */
