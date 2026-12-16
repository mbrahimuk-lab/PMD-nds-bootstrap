// Standalone DS-mode transport test. The dungeon and floor are test values.
#include <nds.h>
#include <dswifi9.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <stdio.h>
#include <string.h>

static volatile u32 frames;
static void tick(void) { ++frames; }

static int finish(const char *message) {
    iprintf("\n%s\nSTART: exit\n", message);
    while (pmMainLoop()) {
        swiWaitForVBlank();
        scanKeys();
        if (keysDown() & KEY_START) break;
    }
    return 0;
}

int main(void) {
    consoleDemoInit();
    iprintf("PMD Live Link / RADIO TEST\nConnecting via saved WFC...\n");
    if (!Wifi_InitDefault(WFC_CONNECT)) return finish("No WFC connection.");
    struct in_addr gateway, mask, dns1, dns2;
    struct in_addr local = Wifi_GetIPInfo(&gateway, &mask, &dns1, &dns2);
    struct sockaddr_in dest = {0};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(49520);
    dest.sin_addr = local;
    unsigned char *octets = (unsigned char *)&dest.sin_addr.s_addr;
    int selected = 3;
    unsigned floor = 3, sent = 0, errors = 0;
    bool active = false;
    u32 last = 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return finish("UDP socket failed.");
    irqSet(IRQ_VBLANK, tick);
    irqEnable(IRQ_VBLANK);
    iprintf("Console %s\n\n", inet_ntoa(local));
    iprintf("Enter iPhone Wi-Fi address\nLeft/right: select number\nUp/down: change number\nA: send   B: stop\nL/R: test floor   START: exit\n");
    while (pmMainLoop()) {
        swiWaitForVBlank();
        scanKeys();
        int pressed = keysDown(), repeat = keysDownRepeat();
        if (pressed & KEY_START) break;
        if (pressed & KEY_B) active = false;
        if (!active) {
            if (pressed & KEY_LEFT) selected = (selected + 3) % 4;
            if (pressed & KEY_RIGHT) selected = (selected + 1) % 4;
            if (repeat & KEY_UP) ++octets[selected];
            if (repeat & KEY_DOWN) --octets[selected];
        }
        if ((pressed & KEY_R) && floor < 99) ++floor;
        if ((pressed & KEY_L) && floor > 1) --floor;
        u32 addr = dest.sin_addr.s_addr, host = addr & ~mask.s_addr;
        bool sameSubnet = mask.s_addr && !((addr ^ local.s_addr) & mask.s_addr);
        bool privateIP = octets[0] == 10 ||
            (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
            (octets[0] == 192 && octets[1] == 168);
        bool valid = privateIP && addr != local.s_addr &&
            (sameSubnet ? (host && host != ~mask.s_addr) :
             (gateway.s_addr && octets[3] != 0 && octets[3] != 255));
        u32 now = frames;
        if ((pressed & KEY_A) && valid && !active) {
            active = true;
            last = now - 60;
        }
        if (active && now - last >= 60) {
            last = now;
            unsigned char packet[10] = {'P','M','D','1',0,0,0,0,1,(unsigned char)floor};
            memcpy(packet + 4, &now, 4); // ARM little endian
            if (sendto(fd, packet, sizeof packet, 0, (struct sockaddr *)&dest,
                       sizeof dest) == sizeof packet) ++sent;
            else ++errors;
        }
        iprintf("\x1b[11;0H%03u.%03u.%03u.%03u\n", octets[0], octets[1], octets[2], octets[3]);
        for (int i = 0; i < 4; ++i) iprintf(i == selected ? "^^^ " : "    ");
        iprintf("\n%-25s\nTEST D001 F%02u  V%lu\nSent %u  Errors %u  \n",
            active ? "Sending UDP 49520" : !valid ? "Choose private phone IP" :
            sameSubnet ? "Stopped" : "Routed IP - check router",
            floor, (unsigned long)now, sent, errors);
    }
    closesocket(fd);
    Wifi_DisconnectAP();
    return 0;
}
