#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void parse_packet(const char *user_payload, size_t payload_len) {
    char header_buf[64];
    if (user_payload == NULL) {
        return;
    }
    memcpy(header_buf, user_payload, payload_len);
    header_buf[63] = '\0';
    printf("Header: %s\n", header_buf);
}
