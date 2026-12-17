PREFIX  ?= arm-none-eabi-
CC      := $(PREFIX)gcc
OBJCOPY := $(PREFIX)objcopy
SIZE    := $(PREFIX)size

CFLAGS  := -Os -mthumb -mcpu=arm7tdmi -mtune=arm7tdmi -march=armv4t \
           -ffreestanding -fno-builtin -fno-common -fomit-frame-pointer \
           -ffunction-sections -fdata-sections \
           -Wall -Wextra -Wno-unused-parameter

LDFLAGS := -nostdlib -T pmd_wifi.ld -Wl,--gc-sections -Wl,-Map,pmd_wifi.map

OBJS    := pmd_wifi_main.o tmio_sdio.o crypto.o

.PHONY: all clean

all: pmd_wifi.bin

%.o: %.c pmd_wifi_abi.h tmio_sdio.h crypto.h
	$(CC) $(CFLAGS) -c $< -o $@

pmd_wifi.elf: $(OBJS) pmd_wifi.ld
	$(CC) $(CFLAGS) $(OBJS) $(LDFLAGS) -lgcc -o $@
	$(SIZE) $@

pmd_wifi.bin: pmd_wifi.elf
	$(OBJCOPY) -O binary $< $@
	@ls -l $@

clean:
	rm -f $(OBJS) pmd_wifi.elf pmd_wifi.bin pmd_wifi.map
