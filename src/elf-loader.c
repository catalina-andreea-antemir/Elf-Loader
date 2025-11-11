// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <string.h>
#include <elf.h>

#define PAGE 4096
#define STACK (8 * 1024 * 1024) //folosim 8MB pt stiva (Linux standard)

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */
	if (*(char *)elf_contents != '\177' || *(char *)(elf_contents + 1) != 'E' || *(char *)(elf_contents + 2) != 'L' || *(char *)(elf_contents + 3) != 'F') {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}
	if (*(char *)(elf_contents + 4) != 2) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */
	unsigned short e_type = *(unsigned short *)(elf_contents + 16);
	unsigned long long load_base = 0;

	if (e_type == 3) {
		void *base = mmap(NULL, 0x100000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (base == MAP_FAILED) {
			fprintf(stderr, "mmap failed\n");
			exit(1);
		}
		load_base = (unsigned long long)base;

		munmap(base, 0x100000);
	}

	unsigned long long phoff = *(unsigned long long *)(elf_contents + 32);
	unsigned short phnum = *(unsigned short *)(elf_contents + 56);
	char *pht = (char *)(elf_contents + phoff);
	unsigned long long phdr_vaddr = 0;
	unsigned short phentsize = *(unsigned short *)(elf_contents + 54);

	for (unsigned short i = 0; i < phnum; i++) {
		char *pht_ptr = pht + i * phentsize;

		unsigned int p_type = *(unsigned int *)(pht_ptr);
		unsigned long long p_offset = *(unsigned long long *)(pht_ptr + 8);
		unsigned long long p_vaddr = *(unsigned long long *)(pht_ptr + 16);
		unsigned long long p_filesz = *(unsigned long long *)(pht_ptr + 32);
		unsigned long long p_memsz = *(unsigned long long *)(pht_ptr + 40);

		if (p_type == 1) {
			int prot = PROT_READ | PROT_WRITE | PROT_EXEC;
			int flags = MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED;

			unsigned long long load_vaddr = p_vaddr + load_base;
			unsigned long long off = load_vaddr % PAGE;
			void *align_addr = (void *)(load_vaddr - off);
			size_t map_size = (size_t)(((p_memsz + off + PAGE - 1) / PAGE) * PAGE);

			void *mapped_addr = mmap(align_addr, map_size, prot, flags, -1, 0);

			if (mapped_addr == MAP_FAILED) {
				fprintf(stderr, "mmap failed\n");
				exit(1);
			}
			memcpy((void *)load_vaddr, elf_contents + p_offset, p_filesz);
			if (p_memsz > p_filesz)
				memset((void *)(load_vaddr + p_filesz), 0, (size_t)(p_memsz - p_filesz));
			if (phdr_vaddr == 0 && phoff >= p_offset && phoff < p_offset + p_filesz)
				phdr_vaddr = load_vaddr + (phoff - p_offset);
		}
	}

	if (phdr_vaddr == 0)
		phdr_vaddr = (unsigned long)pht + load_base;

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */
	for (unsigned short i = 0; i < phnum; i++) {
		char *pht_ptr = pht + i * phentsize;
		unsigned int p_type = *(unsigned int *)pht_ptr;
		unsigned int p_flags = *(unsigned int *)(pht_ptr + 4);
		int prot = 0;

		if (p_type == 1) {
			if (p_flags % 2 != 0)
				prot |= PROT_EXEC;
			if ((p_flags / 2) % 2 != 0)
				prot |= PROT_WRITE;
			if ((p_flags / 4) % 2 != 0)
				prot |= PROT_READ;

			unsigned long long p_vaddr = *(unsigned long long *)(pht_ptr + 16);
			unsigned long long p_memsz = *(unsigned long long *)(pht_ptr + 40);
			unsigned long long load_vaddr = p_vaddr + load_base;
			unsigned long long off = load_vaddr % PAGE;
			void *align_addr = (void *)(load_vaddr - off);
			size_t map_size = (size_t)(((p_memsz + off + PAGE - 1) / PAGE) * PAGE);

			if (mprotect(align_addr, map_size, prot) == -1) {
				fprintf(stderr, "mprotect failed\n");
				exit(1);
			}
		}
	}

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	void *sp = NULL;
	void *stack = mmap(NULL, STACK, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (stack == MAP_FAILED) {
		fprintf(stderr, "mmap failed\n");
		exit(1);
	}

	sp = (void *)((unsigned long)stack + STACK);
	sp = (unsigned long *)sp - 2;
	unsigned char rand_bytes[16];

	for (int i = 0; i < 16; i++)
		rand_bytes[i] = (unsigned char)(rand() % 256);
	memcpy(sp, rand_bytes, 16);
	unsigned long random_addr = (unsigned long)sp;
	int envc = 0;

	while (envp[envc] != NULL)
		envc++;

	unsigned long envp_addrs[envc + 1];

	for (int i = envc - 1; i >= 0; i--) {
		int len = strlen(envp[i]) + 1;

		sp = (char *)sp - len;
		memcpy(sp, envp[i], len);
		envp_addrs[i] = (unsigned long)sp;
	}

	unsigned long argv_addrs[argc + 1];

	for (int i = argc - 1; i >= 0; i--) {
		int len = strlen(argv[i]) + 1;

		sp = (char *)sp - len;
		memcpy(sp, argv[i], len);
		argv_addrs[i] = (unsigned long)sp;
	}

	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = 0;
	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = AT_NULL;

	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = random_addr;
	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = AT_RANDOM;

	if (e_type == 3) {
		sp = (unsigned long *)sp - 1;
		*((unsigned long *)sp) = load_base;
		sp = (unsigned long *)sp - 1;
		*((unsigned long *)sp) = AT_BASE;
	}

	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = PAGE;
	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = AT_PAGESZ;

	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = phnum;
	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = AT_PHNUM;

	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = phentsize;
	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = AT_PHENT;

	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = phdr_vaddr;
	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = AT_PHDR;

	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = 0;

	for (int i = envc - 1; i >= 0; i--) {
		sp = (unsigned long *)sp - 1;
		*((unsigned long *)sp) = envp_addrs[i];
	}

	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = 0;

	for (int i = argc - 1; i >= 0; i--) {
		sp = (unsigned long *)sp - 1;
		*((unsigned long *)sp) = argv_addrs[i];
	}

	sp = (unsigned long *)sp - 1;
	*((unsigned long *)sp) = argc;

	// TODO: Set the entry point and the stack pointer
	unsigned long long ent = *(unsigned long long *)(elf_contents + 24);

	ent += load_base;
	void (*entry)() = (void (*)())ent;

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
