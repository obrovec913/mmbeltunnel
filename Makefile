# Cross-compile mmbeltunnel for Windows with MinGW-w64.
#
# PREFIX must point to an OpenSSL 3.x + bee2evp installation built for the
# same target (see F:\tsr\btls-win\local or /opt/w64mmbeltunnel).
CC ?= x86_64-w64-mingw32-gcc
PREFIX ?= /opt/w64mmbeltunnel

CFLAGS ?= -O2 -Wall -Wextra -std=c11 -D_WIN32_WINNT=0x0601 \
          -Wno-deprecated-declarations
CFLAGS += -I$(PREFIX)/include
LDFLAGS ?= -L$(PREFIX)/lib -lssl -lcrypto -lconfig -lws2_32 -lcrypt32 -lbcrypt

all: mmbeltunnel.exe

SRCS = tunnel.c $(wildcard *.inc)
HDRS = $(wildcard *.inc)

mmbeltunnel.exe: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) -o $@ tunnel.c $(LDFLAGS)

clean:
	rm -f *.o *.exe

.PHONY: all clean
