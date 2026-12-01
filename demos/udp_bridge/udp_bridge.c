#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct UdpPacket {
    char buffer[1024];
};

struct UdpPacket receive_and_respond_udp(int port);

struct UdpPacket receive_and_respond_udp(int port) {
    struct UdpPacket packet;
    memset(&packet, 0, sizeof(packet));

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        perror("socket");
        return packet;
    }

    struct sockaddr_in servaddr;
    memset(&servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = AF_INET;
    servaddr.sin_addr.s_addr = htonl(INADDR_ANY);
    servaddr.sin_port = htons((uint16_t)port);

    if (bind(sockfd, (struct sockaddr *)&servaddr, sizeof(servaddr)) < 0) {
        perror("bind");
        close(sockfd);
        return packet;
    }

    struct sockaddr_in clientaddr;
    socklen_t addrlen = sizeof(clientaddr);
    ssize_t n = recvfrom(sockfd, packet.buffer, sizeof(packet.buffer) - 1, 0,
                         (struct sockaddr *)&clientaddr, &addrlen);
    if (n < 0) {
        perror("recvfrom");
        close(sockfd);
        return packet;
    }
    packet.buffer[n] = '\0';
    printf("C received (%zd bytes): %s\n", n, packet.buffer);

    const char *reply = "Hello from C (UDP)";
    if (sendto(sockfd, reply, strlen(reply), 0,
               (struct sockaddr *)&clientaddr, addrlen) < 0) {
        perror("sendto");
    }

    close(sockfd);
    return packet;
}
