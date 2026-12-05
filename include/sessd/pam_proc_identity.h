/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_PAM_PROC_IDENTITY_H
#define SESSD_PAM_PROC_IDENTITY_H

#include <stddef.h>
#include <sys/types.h>

#define SESSD_PAM_PROC_CGROUP_PATH "/proc/self/cgroup"
#define SESSD_PAM_PROC_MOUNTINFO_PATH "/proc/self/mountinfo"

/**
 * sessd_pam_parse_cgroup() - extract a container identifier from cgroup data.
 *
 * Handles cgroup v1 and v2 paths for Docker, Podman/libpod, CRI-O and
 * containerd, LXC, and systemd-nspawn, plus bare 64-hex container IDs. When a
 * path contains several container levels, the innermost match wins.
 *
 * @param cgroup contents of /proc/self/cgroup.
 * @param out destination buffer, always NUL-terminated.
 * @param out_size destination size.
 *
 * @return 0 on success (out may be empty when no container is detected), or
 *         -EINVAL for an invalid argument.
 */
int sessd_pam_parse_cgroup(const char *cgroup, char *out, size_t out_size);

/**
 * sessd_pam_parse_mountinfo() - recover a container ID from mount data.
 *
 * A private cgroup namespace makes /proc/self/cgroup read as "/". This parser
 * first looks at cgroup mount roots, then at the Docker and Podman bind mounts
 * for /etc/hostname, /etc/hosts, /etc/resolv.conf, and /run/.containerenv,
 * whose source paths carry the full container ID even when cgroup paths do
 * not.
 *
 * @param mountinfo contents of /proc/self/mountinfo.
 * @param out destination buffer, always NUL-terminated.
 * @param out_size destination size.
 *
 * @return 0 on success (out may be empty), or -EINVAL for an invalid argument.
 */
int sessd_pam_parse_mountinfo(const char *mountinfo, char *out, size_t out_size);

/**
 * sessd_pam_resolve_container() - read cgroup/mountinfo and extract an ID.
 *
 * out is set to the empty string when the process is not in a detectable
 * container. The mountinfo fallback is used when the cgroup file has no
 * container marker, which is the normal case for a private cgroup namespace.
 *
 * @param cgroup_path path to /proc/self/cgroup.
 * @param mountinfo_path path to /proc/self/mountinfo, or NULL to disable fallback.
 * @param out destination buffer, always NUL-terminated.
 * @param out_size destination size.
 *
 * @return 0 when the cgroup file was read and parsed (out may be empty), a
 *         negative errno from reading the cgroup file when no fallback mount
 *         identifies a container (typically -ENOENT or -EACCES), or another
 *         negative errno from parsing.
 */
int sessd_pam_resolve_container(const char *cgroup_path, const char *mountinfo_path, char *out,
                                size_t out_size);

#endif /* SESSD_PAM_PROC_IDENTITY_H */
