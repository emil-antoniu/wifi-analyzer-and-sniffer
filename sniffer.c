#include <stdio.h>
#include <pcap.h>

/* https://www.tcpdump.org/pcap.html */
/* Ethernet addresses are 6 bytes */
#define ETHER_ADDR_LEN	6
#define MAC_80211_ADDR_LEN	6

/* Ethernet header */
struct ethernet_header {
	u_char ether_dhost[ETHER_ADDR_LEN]; /* Destination host address */
	u_char ether_shost[ETHER_ADDR_LEN]; /* Source host address */
	u_short ether_type; /* IP? ARP? RARP? etc */
} __attribute__((__packed__));

/* Radiotap header */
struct radiotap_fixed_base_header {
	u_int8_t        it_version;     /* always 0 */
	u_int8_t        it_pad;			/* always 0 */
	u_int16_t       it_len;         /* entire radiotap header length, this included */
	u_int32_t       it_present;     /* which optional fields are included after this one */
} __attribute__((__packed__));

/* 802.11 MAC header */
/* Start after it_len bytes in the 802.11 frame */
struct MAC_80211_header {
	u_int16_t frame_control;
	u_int16_t duration;
	u_char addr_1[MAC_80211_ADDR_LEN];
	u_char addr_2[MAC_80211_ADDR_LEN];
	u_char addr_3[MAC_80211_ADDR_LEN];
	u_int16_t sequence_control;
	// u_char addr_4[MAC_80211_ADDR_LEN];
	// DATA
	// u_int32_t fcs;

} __attribute__((__packed__));

/* LLC/SNAP header */
struct LLC_SNAP_header {
	u_int8_t dsap;
	u_int8_t ssap;
	u_int8_t ctrl;
	u_int8_t oui;
	u_int16_t ethertype;
} __attribute__((__packed__));


/* ethernet headers are always exactly 14 bytes */
#define SIZE_ETHERNET 14
const struct ethernet_header *ethernet; /* The ethernet header */

int main(int argc, char *argv[])
{
	char errbuf[PCAP_ERRBUF_SIZE];
	char *dev = argv[1];

	printf("Device: %s\n", dev);
    
	pcap_t *handle;

	handle = pcap_open_live(dev, BUFSIZ, 0, 1000, errbuf);
	if (handle == NULL) {
		fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
		return(2);
	}

	printf("Which header? %i\n", pcap_datalink(handle)); // 127 https://www.tcpdump.org/linktypes.html

	const u_char *packet;		/* The actual packet */
	struct pcap_pkthdr header;	/* The header that pcap gives us */

	packet = pcap_next(handle, &header);
	printf("Jacked a packet with length of [%d]\n", header.len);

	ethernet = (struct ethernet_header*)(packet);
	
	/* Tests */
	printf("\n\n\n");
	for(unsigned int i = 0; i < ETHER_ADDR_LEN; i++) printf("%c", ethernet->ether_dhost[i]);
	printf("\n");
	for(unsigned int i = 0; i < ETHER_ADDR_LEN; i++) printf("%c", ethernet->ether_shost[i]);
	printf("\n");
	printf("%d", ethernet->ether_type);
	printf("\n");

	// End
	pcap_close(handle);

	return(0);
}