/* Capture outgoing STP frames on the guest's dummy link. */
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_ll addr = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(ETH_P_ALL),
		.sll_ifindex = if_nametoindex("eth2"),
	};
	int fd;

	/* BusyBox sleep in the stock image only accepts whole seconds. */
	if (argc == 2) {
		unsigned int ms = atoi(argv[1]);
		struct timespec duration = { ms / 1000, (ms % 1000) * 1000000 };

		return nanosleep(&duration, NULL);
	}

	fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (fd < 0 || !addr.sll_ifindex ||
	    bind(fd, (struct sockaddr *)&addr, sizeof(addr)))
		return 1;

	setbuf(stdout, NULL);
	puts("monitor ready");
	for (;;) {
		unsigned char frame[2048];
		struct timespec ts;
		socklen_t len = sizeof(addr);
		ssize_t n = recvfrom(fd, frame, sizeof(frame), 0,
				     (struct sockaddr *)&addr, &len);

		if (n < 0)
			return 2;
		if (addr.sll_pkttype != PACKET_OUTGOING || n < 21 ||
		    memcmp(frame, "\x01\x80\xc2\x00\x00\x00", 6) ||
		    memcmp(frame + 14, "\x42\x42\x03\x00\x00", 5))
			continue;

		clock_gettime(CLOCK_MONOTONIC, &ts);
		printf("tx %ld.%03ld version=%u type=%u\n",
		       (long)ts.tv_sec, ts.tv_nsec / 1000000, frame[19], frame[20]);
	}
}
