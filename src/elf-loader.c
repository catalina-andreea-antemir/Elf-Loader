// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <string.h>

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
	unsigned long long phoff = *(unsigned long long *)(elf_contents + 32);
	unsigned short phnum = *(unsigned short *)(elf_contents + 56);
	char *pht = (char *)(elf_contents + phoff);

	for (unsigned short i = 0; i < phnum; i++) {
		char *pht_ptr = pht + i * 56;

		unsigned int p_type = *(unsigned int *)(pht_ptr);
		unsigned long long p_offset = *(unsigned long long *)(pht_ptr + 8);
		unsigned long long p_vaddr = *(unsigned long long *)(pht_ptr + 16);
		unsigned long long p_filesz = *(unsigned long long *)(pht_ptr + 32);
		unsigned long long p_memsz = *(unsigned long long *)(pht_ptr + 40);

		if (p_type == 1) {
			int prot = PROT_READ | PROT_WRITE | PROT_EXEC;
			int flags = MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED;
			int page_size = 4096;

			unsigned long long off = p_vaddr % page_size;
			void *align_addr = (void *)(p_vaddr - off);
			size_t map_size = (size_t)(((p_memsz + off + page_size - 1) / page_size) * page_size);

			void *mapped_addr = mmap(align_addr, map_size, prot, flags, -1, 0);

			if (mapped_addr == MAP_FAILED) {
				exit(5);
			}
			memcpy((void*)p_vaddr, elf_contents + p_offset, p_filesz);
			if (p_memsz > p_filesz) {
				memset((void *)(p_vaddr + p_filesz), 0, (size_t)(p_memsz - p_filesz));
			}

		}
	}

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */
	for (unsigned short i = 0; i < phnum; i++) {
		char *pht_ptr = pht + i * 56;
		unsigned int p_type = *(unsigned int *)pht_ptr;
		unsigned int p_flags = *(unsigned int *)(pht_ptr + 4);

		if (p_type == 1) {
			int prot = 0;
			
			if (p_flags % 2 != 0) {
				prot |= PROT_EXEC;
			}
			if ((p_flags / 2) % 2 != 0) {
				prot |= PROT_WRITE;
			}
			if ((p_flags / 4) % 2 != 0) {
				prot |= PROT_READ;
			}
		
			unsigned long long p_vaddr = *(unsigned long long *)(pht_ptr + 16);
			unsigned long long p_memsz = *(unsigned long long *)(pht_ptr + 40);
			int page_size = 4096;
			unsigned long long off = p_vaddr % page_size;
			void *align_addr = (void *)(p_vaddr - off);
			size_t map_size = (size_t)(((p_memsz + off + page_size - 1) / page_size) * page_size);

			if (mprotect(align_addr, map_size, prot) == -1) {
				exit(6);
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
	void *sp = NULL;

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	unsigned long long ent = *(unsigned long long *)(elf_contents + 24);
	void (*entry)() = (void (*)())ent;
	entry();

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
