////////////////////////
//
//  Created: Oct 30 2025
//  File: parse.c
//
////////////////////////

#include "headers.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t vaddr_to_offset(ElfFile *elf_file, uint64_t vaddr) {
    for (int i = 0; i < elf_file->header.e_phnum; i++) {
        ElfProgramHeader *ph = &elf_file->program_headers[i];
        if (ph->p_type == 1) { // PT_LOAD
            if (vaddr >= ph->p_vaddr && vaddr < ph->p_vaddr + ph->p_filesz) {
                return ph->p_offset + (vaddr - ph->p_vaddr);
            }
        }
    }
    return 0;
}

static uint16_t read16(const unsigned char *buf, int little)
{
    return little ? buf[0] | (buf[1] << 8) : (buf[1] | (buf[0] << 8));
}
static uint32_t read32(const unsigned char *buf, int little)
{
    return little ? (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24)
                  : ((uint32_t)buf[3]) | ((uint32_t)buf[2] << 8) | ((uint32_t)buf[1] << 16) | ((uint32_t)buf[0] << 24);
}
static uint64_t read64(const unsigned char *buf, int little)
{
    uint64_t val = 0;
    for (int i = 0; i < 8; i++)
        val |= (uint64_t)buf[little ? i : 7 - i] << (8 * i);
    return val;
}

/*static int parse_elf_header(FILE *file, ElfHeader *header)
{
    unsigned char buf[64];
    if (fread(buf, 1, 16, file) != 16) return -1;
    if (memcmp(buf, "\x7F""ELF", 4) != 0) return -1;

    memcpy(header->e_ident, buf, 16);
    header->is64 = (buf[4] == 2);
    header->little_endian = (buf[5] == 1);

    if (header->is64) {
        if (fread(buf, 1, 48, file) != 48) return -1;
        header->e_type      = read16(buf + 0, header->little_endian);
        header->e_machine   = read16(buf + 2, header->little_endian);
        header->e_version   = read32(buf + 4, header->little_endian);
        header->e_entry     = read64(buf + 8, header->little_endian);
        header->e_phoff     = read64(buf + 16, header->little_endian);
        header->e_shoff     = read64(buf + 24, header->little_endian);
        header->e_flags     = read32(buf + 32, header->little_endian);
        header->e_ehsize    = read16(buf + 36, header->little_endian);
        header->e_phentsize = read16(buf + 38, header->little_endian);
        header->e_phnum     = read16(buf + 40, header->little_endian);
        header->e_shentsize = read16(buf + 42, header->little_endian);
        header->e_shnum     = read16(buf + 44, header->little_endian);
        header->e_shstrndx  = read16(buf + 46, header->little_endian);
    } else {
        if (fread(buf, 1, 36, file) != 36) return -1;
        header->e_type      = read16(buf + 0, header->little_endian);
        header->e_machine   = read16(buf + 2, header->little_endian);
        header->e_version   = read32(buf + 4, header->little_endian);
        header->e_entry     = read32(buf + 8, header->little_endian);
        header->e_phoff     = read32(buf + 12, header->little_endian);
        header->e_shoff     = read32(buf + 16, header->little_endian);
        header->e_flags     = read32(buf + 20, header->little_endian);
        header->e_ehsize    = read16(buf + 24, header->little_endian);
        header->e_phentsize = read16(buf + 26, header->little_endian);
        header->e_phnum     = read16(buf + 28, header->little_endian);
        header->e_shentsize = read16(buf + 30, header->little_endian);
        header->e_shnum     = read16(buf + 32, header->little_endian);
        header->e_shstrndx  = read16(buf + 34, header->little_endian);
    }
    return 0;
}*/

int parse_elf(const char *path, ElfFile *out)
{
    FILE *file = fopen(path, "rb");
    if (!file) return 0;

    memset(out, 0, sizeof(ElfFile));

// ELF Hearder

    fread(out->header.e_ident, 1, 16, file);

    if (out->header.e_ident[0] != 0x7F ||
        out->header.e_ident[1] != 'E' ||
        out->header.e_ident[2] != 'L' ||
        out->header.e_ident[3] != 'F') {
        fclose(file);
        return 0;
    }

    out->header.is64 = (out->header.e_ident[4] == 2);
    out->header.little_endian = (out->header.e_ident[5] == 1);

    uint8_t hbuf[64];
    size_t hsize = out->header.is64 ? 64 : 52;
    fread(hbuf, 1, hsize - 16, file);

    int le = out->header.little_endian;

    if (out->header.is64) {
        out->header.e_type      = read16(hbuf + 0,  le);
        out->header.e_machine   = read16(hbuf + 2,  le);
        out->header.e_version   = read32(hbuf + 4,  le);
        out->header.e_entry     = read64(hbuf + 8,  le);
        out->header.e_phoff     = read64(hbuf + 16, le);
        out->header.e_shoff     = read64(hbuf + 24, le);
        out->header.e_flags     = read32(hbuf + 32, le);
        out->header.e_ehsize    = read16(hbuf + 36, le);
        out->header.e_phentsize = read16(hbuf + 38, le);
        out->header.e_phnum     = read16(hbuf + 40, le);
        out->header.e_shentsize = read16(hbuf + 42, le);
        out->header.e_shnum     = read16(hbuf + 44, le);
        out->header.e_shstrndx  = read16(hbuf + 46, le);
    } else {
        out->header.e_type      = read16(hbuf + 0,  le);
        out->header.e_machine   = read16(hbuf + 2,  le);
        out->header.e_version   = read32(hbuf + 4,  le);
        out->header.e_entry     = read32(hbuf + 8,  le);
        out->header.e_phoff     = read32(hbuf + 12, le);
        out->header.e_shoff     = read32(hbuf + 16, le);
        out->header.e_flags     = read32(hbuf + 20, le);
        out->header.e_ehsize    = read16(hbuf + 24, le);
        out->header.e_phentsize = read16(hbuf + 26, le);
        out->header.e_phnum     = read16(hbuf + 28, le);
        out->header.e_shentsize = read16(hbuf + 30, le);
        out->header.e_shnum     = read16(hbuf + 32, le);
        out->header.e_shstrndx  = read16(hbuf + 34, le);
    }

// Program Header

    if (out->header.e_phnum > 0) {
        out->program_headers = calloc(out->header.e_phnum, sizeof(ElfProgramHeader));
        fseek(file, out->header.e_phoff, SEEK_SET);

        for (int i = 0; i < out->header.e_phnum; i++) {
            uint8_t pbuf[56];
            fread(pbuf, 1, out->header.e_phentsize, file);

            if (out->header.is64) {
                out->program_headers[i].p_type   = read32(pbuf + 0,  le);
                out->program_headers[i].p_flags  = read32(pbuf + 4,  le);
                out->program_headers[i].p_offset = read64(pbuf + 8,  le);
                out->program_headers[i].p_vaddr  = read64(pbuf + 16, le);
                out->program_headers[i].p_paddr  = read64(pbuf + 24, le);
                out->program_headers[i].p_filesz = read64(pbuf + 32, le);
                out->program_headers[i].p_memsz  = read64(pbuf + 40, le);
                out->program_headers[i].p_align  = read64(pbuf + 48, le);
            } else {
                out->program_headers[i].p_type   = read32(pbuf + 0,  le);
                out->program_headers[i].p_offset = read32(pbuf + 4,  le);
                out->program_headers[i].p_vaddr  = read32(pbuf + 8,  le);
                out->program_headers[i].p_paddr  = read32(pbuf + 12, le);
                out->program_headers[i].p_filesz = read32(pbuf + 16, le);
                out->program_headers[i].p_memsz  = read32(pbuf + 20, le);
                out->program_headers[i].p_flags  = read32(pbuf + 24, le);
                out->program_headers[i].p_align  = read32(pbuf + 28, le);
            }
        }
    }

// Section Header

    if (out->header.e_shnum > 0) {
        out->section_headers = calloc(out->header.e_shnum, sizeof(ElfSectionHeader));
        fseek(file, out->header.e_shoff, SEEK_SET);

        for (int i = 0; i < out->header.e_shnum; i++) {
            uint8_t sbuf[64];
            fread(sbuf, 1, out->header.e_shentsize, file);

            if (out->header.is64) {
                out->section_headers[i].sh_name      = read32(sbuf + 0,  le);
                out->section_headers[i].sh_type      = read32(sbuf + 4,  le);
                out->section_headers[i].sh_flags     = read64(sbuf + 8,  le);
                out->section_headers[i].sh_addr      = read64(sbuf + 16, le);
                out->section_headers[i].sh_offset    = read64(sbuf + 24, le);
                out->section_headers[i].sh_size      = read64(sbuf + 32, le);
                out->section_headers[i].sh_link      = read32(sbuf + 40, le);
                out->section_headers[i].sh_info      = read32(sbuf + 44, le);
                out->section_headers[i].sh_addralign = read64(sbuf + 48, le);
                out->section_headers[i].sh_entsize   = read64(sbuf + 56, le);
            } else {
                out->section_headers[i].sh_name      = read32(sbuf + 0,  le);
                out->section_headers[i].sh_type      = read32(sbuf + 4,  le);
                out->section_headers[i].sh_flags     = read32(sbuf + 8,  le);
                out->section_headers[i].sh_addr      = read32(sbuf + 12, le);
                out->section_headers[i].sh_offset    = read32(sbuf + 16, le);
                out->section_headers[i].sh_size      = read32(sbuf + 20, le);
                out->section_headers[i].sh_link      = read32(sbuf + 24, le);
                out->section_headers[i].sh_info      = read32(sbuf + 28, le);
                out->section_headers[i].sh_addralign = read32(sbuf + 32, le);
                out->section_headers[i].sh_entsize   = read32(sbuf + 36, le);
            }
        }

//Section Name Header

        int str_index = out->header.e_shstrndx;
        ElfSectionHeader *strhdr = &out->section_headers[str_index];

        out->section_names = malloc(strhdr->sh_size);
        fseek(file, strhdr->sh_offset, SEEK_SET);
        fread(out->section_names, 1, strhdr->sh_size, file);
    }

//Parse PT_Dynamic Segment

    ElfDynamic *dyn = NULL;
    int dyn_count = 0;

    for (int i = 0; i < out->header.e_phnum; i++) {
        if (out->program_headers[i].p_type == 2) {  // PT_DYNAMIC
            ElfProgramHeader *ph = &out->program_headers[i];

            int entsize = out->header.is64 ? 16 : 8;
            dyn_count = ph->p_filesz / entsize;

            dyn = calloc(dyn_count, sizeof(ElfDynamic));
            fseek(file, ph->p_offset, SEEK_SET);

            for (int j = 0; j < dyn_count; j++) {
                uint8_t dbuf[16];
                fread(dbuf, 1, entsize, file);

                if (out->header.is64) {
                    dyn[j].d_tag = read64(dbuf + 0, le);
                    dyn[j].d_val = read64(dbuf + 8, le);
                } else {
                    dyn[j].d_tag = read32(dbuf + 0, le);
                    dyn[j].d_val = read32(dbuf + 4, le);
                }
            }

            break;
        }
    }

    if (!dyn) {
        fclose(file);
        return 0; // pas de dynamic = binaire statique = OK
    }
//DT_STRTAB

    uint64_t dynstr_vaddr = 0;
    uint64_t dynstr_size  = 0;

    for (int i = 0; i < dyn_count; i++) {
        if (dyn[i].d_tag == 5)  dynstr_vaddr = dyn[i].d_val; // DT_STRTAB
        if (dyn[i].d_tag == 10) dynstr_size  = dyn[i].d_val; // DT_STRSZ
    }

    char *dynstr = NULL;

    if (dynstr_vaddr && dynstr_size) {
        uint64_t offset = vaddr_to_offset(out, dynstr_vaddr);

        dynstr = malloc(dynstr_size);
        fseek(file, offset, SEEK_SET);
        fread(dynstr, 1, dynstr_size, file);
    }

//DT_NEEDED

    int needed_count = 0;
    for (int i = 0; i < dyn_count; i++)
        if (dyn[i].d_tag == 1) needed_count++;

    out->needed_libs.count = needed_count;
    out->needed_libs.needed = calloc(needed_count, sizeof(char *));

    int idx = 0;
    for (int i = 0; i < dyn_count; i++) {
        if (dyn[i].d_tag == 1) { // DT_NEEDED
            uint32_t name_offset = dyn[i].d_val;
            if (dynstr && name_offset < dynstr_size)
                out->needed_libs.needed[idx++] = strdup(dynstr + name_offset);
        }
    }

//Cleaning the mess so i'm not in trouble

    free(dynstr);
    free(dyn);

    fclose(file);
    return 1;
}
