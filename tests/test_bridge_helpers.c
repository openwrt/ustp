#define _GNU_SOURCE
#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool fail_calloc;

static void *test_calloc(size_t count, size_t size)
{
	if (fail_calloc)
		return NULL;
	return calloc(count, size);
}

#define SYSFS_CLASS_NET "sysfs"
#define calloc test_calloc
#include "../bridge_track.c"
#undef calloc

int log_level;
struct rtnl_handle rth_state;

void Dprintf(int level, const char *fmt, ...);
void Dprintf(int level, const char *fmt, ...)
{
	(void)level;
	(void)fmt;
}

static void test_port_scan(void)
{
	struct dirent **names = NULL;
	int count;

	assert(mkdir(SYSFS_CLASS_NET, 0700) == 0);
	assert(mkdir(SYSFS_CLASS_NET "/br0", 0700) == 0);
	assert(mkdir(SYSFS_CLASS_NET "/br0/brif", 0700) == 0);
	assert(close(creat(SYSFS_CLASS_NET "/br0/brif/eth2", 0600)) == 0);
	assert(close(creat(SYSFS_CLASS_NET "/br0/brif/eth10", 0600)) == 0);
	count = get_port_list("br0", &names);
	assert(count == 2);
	assert(!strcmp(names[0]->d_name, "eth2"));
	assert(!strcmp(names[1]->d_name, "eth10"));
	free(names[0]);
	free(names[1]);
	free(names);

	assert(mkdir(SYSFS_CLASS_NET "/empty", 0700) == 0);
	assert(mkdir(SYSFS_CLASS_NET "/empty/brif", 0700) == 0);
	assert(get_port_list("empty", &names) == 0);
	free(names);
	assert(get_port_list("missing", &names) < 0);
}

static struct dirent **make_names(const char *first, const char *second)
{
	struct dirent **names = calloc(2, sizeof(*names));

	assert(names);
	names[0] = calloc(1, sizeof(*names[0]));
	names[1] = calloc(1, sizeof(*names[1]));
	assert(names[0] && names[1]);
	strcpy(names[0]->d_name, first);
	strcpy(names[1]->d_name, second);
	return names;
}

static void test_port_resolution_errors(void)
{
	struct dirent **names;
	int *ports = (int *)1;

	assert(resolve_port_list(NULL, 0, &ports) == 0);
	assert(ports == NULL);

	names = make_names("ustp-port-does-not-exist", "lo");
	assert(resolve_port_list(names, 2, &ports) == 0);
	assert(ports[0] == 0);
	assert(ports[1] > 0 && ports[1] == (int)if_nametoindex("lo"));
	free(ports);

	names = make_names("lo", "lo");
	fail_calloc = true;
	assert(resolve_port_list(names, 2, &ports) == -1);
	fail_calloc = false;
	assert(ports == NULL);
}

int main(void)
{
	char dir[] = "/tmp/ustp-XXXXXX";

	assert(mkdtemp(dir));
	assert(chdir(dir) == 0);
	test_port_scan();
	test_port_resolution_errors();
	assert(system("rm -rf sysfs") == 0);
	assert(chdir("/") == 0);
	assert(rmdir(dir) == 0);
	return 0;
}
