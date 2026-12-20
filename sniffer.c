#include <stdio.h>
#include <pcap.h>

/* https://www.tcpdump.org/pcap.html */
/* Ethernet addresses are 6 bytes */
#define ETHER_ADDR_LEN	6
#define MAC_80211_ADDR_LEN	6
#define ETHER_HEADER_LEN 14 // always 14

/* Ethernet header */
struct ethernet_header {
	u_char ether_dhost[ETHER_ADDR_LEN]; /* Destination host address */
	u_char ether_shost[ETHER_ADDR_LEN]; /* Source host address */
	u_short ether_type; /* IP? ARP? RARP? etc */
} __attribute__((__packed__));

/* Radiotap header is the fixed base header + extended bitmasks + variable-length radio fields */
/* Radiotap fixed base header - always 8 bytes */
struct radiotap_fixed_base_header {
	u_int8_t        it_version;     /* always 0 */
	u_int8_t        it_pad;			/* always 0 */
	u_int16_t       it_len;         /* entire radiotap header length, this included */
	u_int32_t       it_present;     /* which optional fields are included after this one */
} __attribute__((__packed__));

/* 4-byte extended bitmasks and variable-length radio fields */
/* only needed for frequency and signal strength */

/* 802.11 MAC header - 24 or 26 bytes */
/* Start exactly after it_len bytes in the 802.11 frame */
struct MAC_80211_header {
	u_int16_t frame_control; // check bit by bit
	u_int16_t duration;
	u_char addr_1[MAC_80211_ADDR_LEN];
	u_char addr_2[MAC_80211_ADDR_LEN];
	u_char addr_3[MAC_80211_ADDR_LEN];
	u_int16_t sequence_control;
	// u_char addr_4[MAC_80211_ADDR_LEN]; // WDS frames when both the To DS and From DS bits in frame_control are set to 1
	// DATA
	// u_int32_t fcs; // trailer

} __attribute__((__packed__));

/* LLC/SNAP header - fixed 8 bytes */
struct LLC_SNAP_header {
	u_int8_t dsap;
	u_int8_t ssap;
	u_int8_t ctrl;
	u_int8_t oui[3];
	u_int16_t ethertype;
} __attribute__((__packed__));

void bit_parser_u_char (u_char field) {

}

void bit_parser_u_short (u_char field) {

}

void bit_parser_u_int8_t (u_int8_t field) {
    for (int8_t i = sizeof(u_int8_t) * 8 - 1; i >= 0; i--) {
        printf("%d", (field >> i) & 1);
    }
    printf("\n");
}

void bit_parser_u_int16_t (u_int16_t field) {

}

void bit_parser_u_int32_t (int32_t field) {

}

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

	u_int16_t linktype = pcap_datalink(handle);

	for (u_int8_t i = 0; i <= 1; i++) {
		switch (linktype) {
			case 1:
				{
				printf("LINKTYPE_ETHERNET - %i\n", linktype);

				const u_char *packet;		/* The actual packet */
				struct pcap_pkthdr header;	/* The header that pcap gives us */
				const struct ethernet_header *ethernet; /* The ethernet header */

				packet = pcap_next(handle, &header); /* The actual packet */
				printf("Jacked a packet with length of [%d]\n", header.len);
				// ethernet = (struct ethernet_header*)(packet);

		    	break;
				}
			case 127:
				{
				printf("LINKTYPE_IEEE802_11_RADIOTAP - %i\n", linktype);

				const u_char *packet;		/* The actual packet */
				struct pcap_pkthdr header;	/* The header that pcap gives us */
				const struct radiotap_fixed_base_header *radiotap;
				const struct MAC_80211_header *mac;
				const struct LLC_SNAP_header *llc_snap;

				packet = pcap_next(handle, &header); /* The actual packet */
				printf("Jacked a packet with length of [%d]\n", header.len);

				// Typecasting
				radiotap = (struct radiotap_fixed_base_header*)(packet);
				mac = (struct MAC_80211_header*)(packet + radiotap->it_len);
				llc_snap = (struct LLC_SNAP_header*)(packet + radiotap->it_len + 24); // leave QoS out for now

		    	printf("Fixed base radiotap header fields:\n");
		    	printf(" - version: "); bit_parser_u_int8_t(radiotap->it_version);
		    	printf(" - pad: %i\n", radiotap->it_pad);
		    	printf(" - len: %i\n", radiotap->it_len);
		    	printf(" - present: %i\n", radiotap->it_present);

				// skip it_len bytes

		    	printf("MAC header fields:\n");
		    	printf(" - frame_control: %i\n", mac->frame_control);
		    	printf(" - duration: %i\n", mac->duration);
		    	printf(" - mac_addr_1: %s\n", mac->addr_1);
		    	printf(" - mac_addr_2: %s\n", mac->addr_2);
		    	printf(" - mac_addr_3: %s\n", mac->addr_3);
		    	printf(" - sequence_control: %i\n", mac->sequence_control);

		    	break;
				}
			default:
				{
		    	printf("Received neither a radiotap or ethernet header - %i\n", linktype);
				return 2;
				}
		}
	}
	
	/* Tests */
	// printf("\n\n\n");
	// for(unsigned int i = 0; i < ETHER_ADDR_LEN; i++) printf("%c", ethernet->ether_dhost[i]);
	// printf("\n");
	// for(unsigned int i = 0; i < ETHER_ADDR_LEN; i++) printf("%c", ethernet->ether_shost[i]);
	// printf("\n");
	// printf("%d", ethernet->ether_type);
	// printf("\n");

	// End
	pcap_close(handle);

	return(0);
}