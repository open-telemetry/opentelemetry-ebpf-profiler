.PHONY: all

CC ?= cc
OBJCOPY ?= objcopy
STRIP ?= strip
CLANG ?= $(shell command -v clang-17 || echo clang)

BINARIES=fixed-address \
	go-binary \
	go-binary-no-buildinfo-section \
	go-binary-no-sections \
	without-debug-syms \
	relative-relocs

all: $(BINARIES)

clean:
	rm -f $(BINARIES)

# lld stores RELATIVE-relocated pointers as zero in the file; ld.bfd stores the value.
relative-relocs: relative-relocs.c
	$(CLANG) -fPIE -pie -fuse-ld=lld -rdynamic -Wl,-z,nopack-relative-relocs $< -o $@

without-debug-syms: test.c
	$(CC) $< -s -o $@

fixed-address: fixed-address.c fixed-address.ld
	# The following command will likely print a warning (about a missing -T option), which should be ignored.
	# Removing the warning would require passing a fully-fledged linker script to bypass gcc's default.
	$(CC) $^ -o $@

go-binary: gotest.go
	go build -o go-binary -ldflags "-w -s" gotest.go

go-binary-no-buildinfo-section: go-binary
	$(OBJCOPY) --rename-section .go.buildinfo=.go.buildinfo.hidden $< $@

go-binary-no-sections: go-binary
	$(STRIP) --strip-section-headers -o $@ $<
