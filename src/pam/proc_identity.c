/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/pam_proc_identity.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "sessd/common.h"
#include "sessd/util_string.h"

#define SESSD_PAM_PROC_READ_LIMIT ((size_t)16U * (size_t)1024U * (size_t)1024U)
#define SESSD_PAM_CONTAINER_HEX_LEN 64U

struct id_candidate {
	const char *data;
	size_t      length;
};

static bool
segment_equals(const char *segment, size_t length, const char *text)
{
	size_t text_length = strlen(text);

	return length == text_length && memcmp(segment, text, length) == 0;
}

static bool
is_hex_digit(char value)
{
	return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f') ||
	       (value >= 'A' && value <= 'F');
}

static bool
segment_is_hex_id(const char *segment, size_t length)
{
	if (length != SESSD_PAM_CONTAINER_HEX_LEN) {
		return false;
	}
	for (size_t index = 0; index < length; ++index) {
		if (!is_hex_digit(segment[index])) {
			return false;
		}
	}
	return true;
}

static bool
has_scope_suffix(const char *segment, size_t length)
{
	static const char suffix[] = ".scope";
	size_t            suffix_length = sizeof(suffix) - 1U;

	return length > suffix_length &&
	       memcmp(segment + length - suffix_length, suffix, suffix_length) == 0;
}

static bool
segment_is_printable_name(const char *name, size_t length)
{
	for (size_t index = 0; index < length; ++index) {
		unsigned char value = (unsigned char)name[index];

		/* Reject C0/DEL controls and non-ASCII bytes: container identifiers
		 * must be printable ASCII, not ANSI escapes or arbitrary binary. */
		if (value < 0x20U || value >= 0x7fU) {
			return false;
		}
	}
	return true;
}

static void
candidate_set(struct id_candidate *candidate, const char *data, size_t length, size_t out_size)
{
	if (data == NULL || length == 0U || length + 1U > out_size) {
		return;
	}
	candidate->data = data;
	candidate->length = length;
}

static void
consider_scope_prefix(const char *segment, size_t length, const char *prefix, size_t prefix_length,
                      bool require_hex, struct id_candidate *candidate, size_t out_size)
{
	static const char suffix[] = ".scope";
	size_t            suffix_length = sizeof(suffix) - 1U;
	const char       *id;
	size_t            id_length;

	if (length <= prefix_length + suffix_length ||
	    memcmp(segment, prefix, prefix_length) != 0 || !has_scope_suffix(segment, length)) {
		return;
	}
	id = segment + prefix_length;
	id_length = length - prefix_length - suffix_length;
	if (require_hex && !segment_is_hex_id(id, id_length)) {
		return;
	}
	candidate_set(candidate, id, id_length, out_size);
}

static void
consider_segment(const char *segment, size_t length, struct id_candidate *candidate,
                 size_t out_size)
{
	static const char lxc_payload[] = "lxc.payload.";
	size_t            lxc_payload_length = sizeof(lxc_payload) - 1U;

	/* Hard-coded 7U/5U/15U on purpose: yes, counted on fingers. All runtimes use
	 * fixed literals, so an off-by-one sticks out in review, maybe...? Beats
	 * burning a strlen() call on every cgroup line. */
	consider_scope_prefix(segment, length, "docker-", 7U, true, candidate, out_size);
	consider_scope_prefix(segment, length, "libpod-", 7U, true, candidate, out_size);
	consider_scope_prefix(segment, length, "crio-", 5U, true, candidate, out_size);
	consider_scope_prefix(segment, length, "cri-containerd-", 15U, true, candidate, out_size);
	/* systemd-nspawn names are not hex IDs, so this one skips the hex check. */
	consider_scope_prefix(segment, length, "machine-", 8U, false, candidate, out_size);
	if (length > lxc_payload_length && memcmp(segment, lxc_payload, lxc_payload_length) == 0 &&
	    segment_is_printable_name(segment + lxc_payload_length, length - lxc_payload_length)) {
		candidate_set(candidate, segment + lxc_payload_length, length - lxc_payload_length,
		              out_size);
	}
	if (segment_is_hex_id(segment, length)) {
		candidate_set(candidate, segment, length, out_size);
	}
}

static bool
next_segment(const char **cursor, const char *end, const char **segment, size_t *length)
{
	const char *position = *cursor;

	while (position < end && *position == '/') {
		position += 1;
	}
	if (position >= end) {
		*cursor = position;
		return false;
	}
	*segment = position;
	while (position < end && *position != '/') {
		position += 1;
	}
	*length = (size_t)(position - *segment);
	*cursor = position;
	return true;
}

static void
scan_cgroup_path(const char *path, const char *end, struct id_candidate *candidate, size_t out_size)
{
	const char *cursor = path;
	const char *segment = NULL;
	size_t      length = 0;

	while (next_segment(&cursor, end, &segment, &length)) {
		/* Each later hit overwrites the earlier one, so the innermost
		 * container wins. A process nested in two containers wants the
		 * ID of the one it actually runs in, not the outer host. */
		consider_segment(segment, length, candidate, out_size);
		if (segment_equals(segment, length, "docker") ||
		    segment_equals(segment, length, "libpod") ||
		    segment_equals(segment, length, "lxc")) {
			const char *lookahead = cursor;
			const char *next = NULL;
			size_t      next_length = 0;
			bool        is_docker = segment_equals(segment, length, "docker");

			/* A bare "docker" segment can be followed by a non-ID control
			 * group name; a libpod/lxc segment can carry a printable name,
			 * but only when no candidate has been established yet. A valid
			 * 64-hex ID must never be clobbered by lookahead junk. */
			bool has_hex_id = candidate->data != NULL &&
			                  segment_is_hex_id(candidate->data, candidate->length);

			if (next_segment(&lookahead, end, &next, &next_length) &&
			    (segment_is_hex_id(next, next_length) ||
			     (!has_hex_id && candidate->data == NULL && !is_docker &&
			      segment_is_printable_name(next, next_length)))) {
				candidate_set(candidate, next, next_length, out_size);
			}
		}
	}
}

static void
parse_cgroup_line(const char *line, const char *end, struct id_candidate *candidate,
                  size_t out_size)
{
	const char *cursor = line;

	while (cursor < end && *cursor != ':') {
		cursor += 1;
	}
	if (cursor >= end) {
		return;
	}
	cursor += 1;
	while (cursor < end && *cursor != ':') {
		cursor += 1;
	}
	if (cursor >= end) {
		return;
	}
	scan_cgroup_path(cursor + 1, end, candidate, out_size);
}

static bool
next_token(const char **cursor, const char *end, const char **token, size_t *length)
{
	const char *position = *cursor;

	while (position < end && (*position == ' ' || *position == '\t')) {
		position += 1;
	}
	if (position >= end) {
		*cursor = position;
		return false;
	}
	*token = position;
	while (position < end && *position != ' ' && *position != '\t') {
		position += 1;
	}
	*length = (size_t)(position - *token);
	*cursor = position;
	return true;
}

static bool
identity_mount_point(const char *mount_point, size_t length)
{
	return segment_equals(mount_point, length, "/etc/hostname") ||
	       segment_equals(mount_point, length, "/etc/hosts") ||
	       segment_equals(mount_point, length, "/etc/resolv.conf") ||
	       segment_equals(mount_point, length, "/run/.containerenv");
}

static void
consider_mount_marker(const char *root, size_t root_length, const char *marker,
                      struct id_candidate *candidate, size_t out_size)
{
	size_t marker_length = strlen(marker);

	if (root_length <= marker_length) {
		return;
	}
	/* The ID is not always at the start of the root: overlay drivers can
	 * prepend their own layers, so we scan every offset for the marker and
	 * read the ID that follows it up to the next '/'. A plain prefix check
	 * would miss those mounts silently. */
	for (size_t index = 0; index + marker_length <= root_length; ++index) {
		if (memcmp(root + index, marker, marker_length) == 0) {
			const char *id = root + index + marker_length;
			size_t      remaining = root_length - index - marker_length;
			size_t      id_length = 0;

			while (id_length < remaining && id[id_length] != '/') {
				id_length += 1U;
			}
			if (segment_is_hex_id(id, id_length)) {
				candidate_set(candidate, id, id_length, out_size);
			}
		}
	}
}

static void
parse_mountinfo_line(const char *line, const char *end, struct id_candidate *candidate,
                     size_t out_size)
{
	const char *cursor = line;
	const char *token = NULL;
	size_t      length = 0;
	const char *root = NULL;
	size_t      root_length = 0;
	const char *mount_point = NULL;
	size_t      mount_point_length = 0;
	const char *fstype = NULL;
	size_t      fstype_length = 0;
	size_t      index = 0;
	bool        separator = false;

	while (next_token(&cursor, end, &token, &length)) {
		if (index == 3U) {
			root = token;
			root_length = length;
		} else if (index == 4U) {
			mount_point = token;
			mount_point_length = length;
		}
		if (!separator) {
			if (length == 1U && token[0] == '-') {
				separator = true;
			}
		} else {
			fstype = token;
			fstype_length = length;
			break;
		}
		index += 1U;
	}
	if (root == NULL || fstype == NULL) {
		return;
	}
	if (segment_equals(fstype, fstype_length, "cgroup") ||
	    segment_equals(fstype, fstype_length, "cgroup2")) {
		scan_cgroup_path(root, root + root_length, candidate, out_size);
	}
	if (mount_point != NULL && identity_mount_point(mount_point, mount_point_length)) {
		consider_mount_marker(root, root_length, "/docker/containers/", candidate,
		                      out_size);
		consider_mount_marker(root, root_length, "/containers/overlay-containers/",
		                      candidate, out_size);
		consider_mount_marker(root, root_length, "/containers/storage/overlay-containers/",
		                      candidate, out_size);
	}
}

static int
read_text_file(const char *path, char **out)
{
	char  *buffer = NULL;
	size_t capacity = 0;
	size_t length = 0;
	int    fd;
	int    rc = 0;

	if (path == NULL || out == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return -errno;
	}
	for (;;) {
		if (length + 1U >= capacity) {
			size_t next_capacity = capacity == 0U ? 4096U : capacity * 2U;
			char  *grown;

			/* /proc files are small by nature; a path that keeps growing
			 * past 16 MiB is not a container file but runaway input, so
			 * stop instead of letting a PAM login allocate without bound. */
			if (next_capacity > SESSD_PAM_PROC_READ_LIMIT) {
				rc = -EFBIG;
				break;
			}
			grown = realloc(buffer, next_capacity);
			if (grown == NULL) {
				rc = -ENOMEM;
				break;
			}
			buffer = grown;
			capacity = next_capacity;
		}
		{
			ssize_t count = read(fd, buffer + length, capacity - length - 1U);

			if (count < 0) {
				/* A signal (common during PAM auth) must not turn a valid
				 * /proc read into a failure; just retry the same offset. */
				if (errno == EINTR) {
					continue;
				}
				rc = -errno;
				break;
			}
			if (count == 0) {
				break;
			}
			length += (size_t)count;
		}
	}
	(void)close(fd);
	if (rc != 0) {
		free(buffer);
		return rc;
	}
	if (buffer == NULL) {
		buffer = calloc(1U, 1U);
		if (buffer == NULL) {
			return -ENOMEM;
		}
	}
	buffer[length] = '\0';
	*out = buffer;
	return 0;
}

int
sessd_pam_parse_cgroup(const char *cgroup, char *out, size_t out_size)
{
	struct id_candidate candidate = { 0 };
	const char         *line;

	if (cgroup == NULL || out == NULL || out_size == 0U) {
		return -EINVAL;
	}
	line = cgroup;
	while (*line != '\0') {
		const char *newline = strchr(line, '\n');
		const char *line_end = newline == NULL ? line + strlen(line) : newline;
		const char *parse_end = line_end;

		while (parse_end > line && parse_end[-1] == '\r') {
			parse_end -= 1;
		}
		parse_cgroup_line(line, parse_end, &candidate, out_size);
		if (newline == NULL) {
			break;
		}
		line = newline + 1;
	}
	(void)sessd_copy_slice(out, out_size, candidate.data, candidate.length);
	return 0;
}

int
sessd_pam_parse_mountinfo(const char *mountinfo, char *out, size_t out_size)
{
	struct id_candidate candidate = { 0 };
	const char         *line;

	if (mountinfo == NULL || out == NULL || out_size == 0U) {
		return -EINVAL;
	}
	line = mountinfo;
	while (*line != '\0') {
		const char *newline = strchr(line, '\n');
		const char *line_end = newline == NULL ? line + strlen(line) : newline;
		const char *parse_end = line_end;

		while (parse_end > line && parse_end[-1] == '\r') {
			parse_end -= 1;
		}
		parse_mountinfo_line(line, parse_end, &candidate, out_size);
		if (newline == NULL) {
			break;
		}
		line = newline + 1;
	}
	(void)sessd_copy_slice(out, out_size, candidate.data, candidate.length);
	return 0;
}

int
sessd_pam_resolve_container(const char *cgroup_path, const char *mountinfo_path, char *out,
                            size_t out_size)
{
	char *text = NULL;
	int   cgroup_rc;

	if (cgroup_path == NULL || out == NULL || out_size == 0U) {
		return -EINVAL;
	}
	out[0] = '\0';
	cgroup_rc = read_text_file(cgroup_path, &text);
	if (cgroup_rc == 0) {
		int parse_rc = sessd_pam_parse_cgroup(text, out, out_size);

		free(text);
		if (parse_rc != 0) {
			return parse_rc;
		}
		if (out[0] != '\0') {
			return 0;
		}
	}
	/* A private cgroup namespace hides the container path in /proc/self/cgroup,
	 * so fall back to mountinfo only when cgroup gave us nothing. We still keep
	 * the cgroup read error: if neither source identifies a container, the
	 * caller needs to know that the primary file could not be read at all. */
	if (mountinfo_path != NULL) {
		text = NULL;
		if (read_text_file(mountinfo_path, &text) == 0) {
			int parse_rc = sessd_pam_parse_mountinfo(text, out, out_size);

			free(text);
			if (parse_rc != 0) {
				return parse_rc;
			}
			if (out[0] != '\0') {
				return 0;
			}
		}
	}
	if (cgroup_rc != 0) {
		out[0] = '\0';
		return cgroup_rc;
	}
	return 0;
}
