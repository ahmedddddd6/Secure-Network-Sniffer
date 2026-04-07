#include <stdio.h>
#include <pcap.h>

void packet_handler(u_char *user, const struct pcap_pkthdr *header, const u_char *packet) {
    pcap_dumper_t *dumper = (pcap_dumper_t *)user;
    pcap_dump((u_char *)dumper, header, packet);
    printf("Packet captured and saved. Size: %d bytes\n", header->len);
}

int main() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    pcap_dumper_t *dumper;
    pcap_if_t *alldevs; // New way to store devices
    char *dev;

    // 1. Get all available network devices
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        printf("Error finding devices: %s\n", errbuf);
        return 1;
    }

    // 2. Use the first device found
    dev = alldevs->name;
    if (dev == NULL) {
        printf("No devices found.\n");
        return 1;
    }

    // 3. Open the device
    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        printf("Error opening device: %s\n", errbuf);
        return 1;
    }

    dumper = pcap_dump_open(handle, "captured_data.pcap");
    if (dumper == NULL) {
        printf("Error opening save file\n");
        return 1;
    }

    printf("Sniffing on: %s\n", dev);

    pcap_loop(handle, 20, packet_handler, (u_char *)dumper);

    // Free the device list memory
    pcap_freealldevs(alldevs); 
    
    pcap_dump_close(dumper);
    pcap_close(handle);

    printf("Done! Saved to 'captured_data.pcap'\n");
    return 0;
}
