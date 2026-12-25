#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "netif_utils.h"

#define TEST_ROOT "sysfs"

int log_level;

void Dprintf(int level, const char *fmt, ...);
void Dprintf(int level, const char *fmt, ...)
{
	(void)level;
	(void)fmt;
}

static void make_parent(const char *ifname, const char *subdir)
{
	char path[256];

	snprintf(path, sizeof(path), TEST_ROOT "/%s", ifname);
	assert(mkdir(TEST_ROOT, 0700) == 0 || errno == EEXIST);
	assert(mkdir(path, 0700) == 0 || errno == EEXIST);
	snprintf(path, sizeof(path), TEST_ROOT "/%s/%s", ifname, subdir);
	assert(mkdir(path, 0700) == 0 || errno == EEXIST);
}

static void write_value(const char *ifname, const char *subdir,
			const char *file, const char *value)
{
	char path[256];
	int fd;
	ssize_t len = strlen(value);

	make_parent(ifname, subdir);
	snprintf(path, sizeof(path), TEST_ROOT "/%s/%s/%s", ifname, subdir,
		 file);
	fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
	assert(fd >= 0);
	assert(write(fd, value, len) == len);
	assert(close(fd) == 0);
}

static int open_fd_count(void)
{
	DIR *dir = opendir("/proc/self/fd");
	struct dirent *entry;
	int count = 0;

	assert(dir);
	while ((entry = readdir(dir)) != NULL)
		if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, ".."))
			count++;
	closedir(dir);
	return count;
}

static void test_read_error_closes_fd(void)
{
	int before;

	make_parent("port-test", "brport");
	assert(mkdir(TEST_ROOT "/port-test/brport/bpdu_filter", 0700) == 0);
	before = open_fd_count();
	assert(get_bpdu_filter("port-test") == -1);
	assert(open_fd_count() == before);
}

static void test_invalid_bpdu_filter(void)
{
	write_value("bad-filter", "brport", "bpdu_filter", "invalid\n");
	assert(get_bpdu_filter("bad-filter") == -1);
}

int main(void)
{
	char dir[] = "/tmp/ustp-XXXXXX";

	assert(mkdtemp(dir));
	assert(chdir(dir) == 0);
	test_read_error_closes_fd();
	test_invalid_bpdu_filter();
	assert(system("rm -rf sysfs") == 0);
	assert(chdir("/") == 0);
	assert(rmdir(dir) == 0);
	return 0;
}
