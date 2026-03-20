#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tmate.h"
#include "tmate-tunnel.h"
#include "tmate-protocol.h"

/*
 * Protocol-based forwarding: SSH client -L relayed through tmate server.
 *
 * Flow:
 *   ssh client -L 8080:localhost:80 session@ssh.tmate.io
 *     -> tmate server receives direct-tcpip channel request
 *     -> server sends TMATE_IN_FORWARD_OPEN to tmate host
 *     -> host connects to localhost:80 and confirms with TMATE_OUT_FORWARD_OPENED
 *     -> data shuttled via TMATE_IN/OUT_FORWARD_DATA
 *     -> either side can close with TMATE_IN/OUT_FORWARD_CLOSE
 */

static int
connect_to_host(const char *host, int port)
{
	struct addrinfo hints, *res, *ai;
	char portstr[16];
	int fd;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	snprintf(portstr, sizeof(portstr), "%d", port);

	if (getaddrinfo(host, portstr, &hints, &res) != 0)
		return -1;

	fd = -1;
	for (ai = res; ai; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0)
			continue;
		if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
			break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);

	if (fd >= 0)
		fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);

	return fd;
}

static struct forwarded_conn *
find_forwarded_conn(struct tmate_session *session, int forward_id)
{
	struct forwarded_conn *fc;
	TAILQ_FOREACH(fc, &session->fwd_conns, entry) {
		if (fc->forward_id == forward_id)
			return fc;
	}
	return NULL;
}

static void
forwarded_conn_free(struct forwarded_conn *fc)
{
	if (fc->ev_read) {
		event_del(fc->ev_read);
		event_free(fc->ev_read);
	}
	if (fc->local_fd >= 0)
		close(fc->local_fd);

	TAILQ_REMOVE(&fc->session->fwd_conns, fc, entry);
	free(fc);
}

/*
 * Called when the local TCP socket has data to read.
 * Send it back to the server via TMATE_OUT_FORWARD_DATA.
 */
static void
forwarded_conn_read_cb(__unused evutil_socket_t fd, __unused short what,
		       void *arg)
{
	struct forwarded_conn *fc = arg;
	char buf[16384];
	ssize_t nread;

	nread = read(fc->local_fd, buf, sizeof(buf));
	if (nread <= 0) {
		tmate_forward_close(fc->forward_id);
		forwarded_conn_free(fc);
		return;
	}

	tmate_forward_data(fc->forward_id, buf, nread);
}

void
tmate_handle_forward_open(struct tmate_session *session,
			  int forward_id, const char *dest_host, int dest_port)
{
	struct forwarded_conn *fc;
	int fd;

	fd = connect_to_host(dest_host, dest_port);
	if (fd < 0) {
		tmate_info("Forward %d: cannot connect to %s:%d: %s",
			   forward_id, dest_host, dest_port, strerror(errno));
		tmate_forward_opened(forward_id, 1);
		return;
	}

	fc = xcalloc(1, sizeof *fc);
	fc->forward_id = forward_id;
	fc->local_fd = fd;
	fc->session = session;
	TAILQ_INSERT_TAIL(&session->fwd_conns, fc, entry);

	fc->ev_read = event_new(session->ev_base, fd,
				EV_READ | EV_PERSIST,
				forwarded_conn_read_cb, fc);
	event_add(fc->ev_read, NULL);

	tmate_forward_opened(forward_id, 0);
	tmate_debug("Forward %d: connected to %s:%d",
		    forward_id, dest_host, dest_port);
}

void
tmate_handle_forward_data(struct tmate_session *session,
			  int forward_id, const char *data, size_t len)
{
	struct forwarded_conn *fc;
	ssize_t written;
	size_t offset = 0;

	fc = find_forwarded_conn(session, forward_id);
	if (!fc)
		return;

	while (offset < len) {
		written = write(fc->local_fd, data + offset, len - offset);
		if (written < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			tmate_forward_close(forward_id);
			forwarded_conn_free(fc);
			return;
		}
		offset += written;
	}
}

void
tmate_handle_forward_close(struct tmate_session *session, int forward_id)
{
	struct forwarded_conn *fc;

	fc = find_forwarded_conn(session, forward_id);
	if (!fc)
		return;

	tmate_debug("Forward %d: closed by server", forward_id);
	forwarded_conn_free(fc);
}

void
tmate_forwarded_conns_stop(struct tmate_session *session)
{
	struct forwarded_conn *fc, *tmp;

	TAILQ_FOREACH_SAFE(fc, &session->fwd_conns, entry, tmp)
		forwarded_conn_free(fc);
}
