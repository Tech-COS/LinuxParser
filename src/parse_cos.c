//
// Created by user on 12/29/25.
//

#include "headers.h"
#include "kernel/lib/string.h"
#include <stddef.h>
#include <stdint.h>
#include "linux_parser.h"

extern void cos_printf(const char *str, ...);
extern void cos_free(void *ptr);
extern void *cos_malloc(uint64_t size);
extern void cos_memcpy(void *dest_buffer, void *source_buffer, unsigned long data_size);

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

BinFileData_t *linux64_fill_bin_file_data(uint8_t *binary)
{

    //FILE *file = fopen(path, "rb");
    //if (!file) return 0;
    //memset(out, 0, sizeof(ElfFile));

    BinFileData_t *bin_file_data = (BinFileData_t *)cos_malloc(sizeof(BinFileData_t));
    if (!bin_file_data)
        return NULL;
    memset(bin_file_data, 0, sizeof(struct BinFileData));

// ELF Hearder

    ElfFile *out = (ElfFile *)cos_malloc(sizeof(ElfFile));
    if (!out)
    {
        cos_free(bin_file_data);
        return NULL;
    }
    memset(out, 0, sizeof(ElfFile));

    cos_memcpy(out->header.e_ident, binary, 16);

    if (out->header.e_ident[0] != 0x7F ||
        out->header.e_ident[1] != 'E' ||
        out->header.e_ident[2] != 'L' ||
        out->header.e_ident[3] != 'F' ||
        out->header.e_ident[4] != 0x2 ||
        out->header.e_ident[5] != 0x1) {
        cos_free(out);
        cos_free(bin_file_data);
        return NULL;
    }

    out->header.is64 = (out->header.e_ident[4] == 2);
    out->header.little_endian = (out->header.e_ident[5] == 1);

    uint8_t hbuf[64];
    size_t hsize = out->header.is64 ? 64 : 52;
    cos_memcpy(hbuf, &binary[16], hsize - 16);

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
        out->program_headers = (ElfProgramHeader *)cos_malloc(out->header.e_phnum * sizeof(ElfProgramHeader));

        for (int i = 0; i < out->header.e_phnum; ++i) {
            uint8_t pbuf[56];
            cos_memcpy(pbuf, &binary[out->header.e_phoff + i * out->header.e_phentsize], out->header.e_phentsize);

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

    if (out->header.e_shnum > 0)
    {
        out->section_headers = cos_malloc(out->header.e_shnum * sizeof(ElfSectionHeader));

        for (int i = 0; i < out->header.e_shnum; i++)
        {
            uint8_t sbuf[64];
            cos_memcpy(sbuf, &binary[out->header.e_shoff + i * out->header.e_shentsize], out->header.e_shentsize);

            if (out->header.is64)
            {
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
            } else
            {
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

        out->section_names = (char **)&binary[strhdr->sh_offset];
    }

//Parse PT_Dynamic Segment

    ElfDynamic *dyn = NULL;
    int dyn_count = 0;

    for (int i = 0; i < out->header.e_phnum; i++)
    {
        if (out->program_headers[i].p_type == 2)
        {  // PT_DYNAMIC
            ElfProgramHeader *ph = &out->program_headers[i];

            int entsize = out->header.is64 ? 16 : 8;
            dyn_count = ph->p_filesz / entsize;

            dyn = cos_malloc(dyn_count * sizeof(ElfDynamic));

            for (int j = 0; j < dyn_count; j++)
            {
                uint8_t dbuf[16];
                cos_memcpy(dbuf, &binary[ph->p_offset + j * entsize], entsize);

                if (out->header.is64)
                {
                    dyn[j].d_tag = read64(dbuf + 0, le);
                    dyn[j].d_val = read64(dbuf + 8, le);
                } else
                {
                    dyn[j].d_tag = read32(dbuf + 0, le);
                    dyn[j].d_val = read32(dbuf + 4, le);
                }
            }

            break;
        }
    }

//DT_STRTAB

    uint64_t dynstr_vaddr = 0;
    uint64_t dynstr_size  = 0;
    char *dynstr = NULL;

    if (dyn)
    {
        for (int i = 0; i < dyn_count; i++)
        {
            if (dyn[i].d_tag == 5)  dynstr_vaddr = dyn[i].d_val; // DT_STRTAB
            if (dyn[i].d_tag == 10) dynstr_size  = dyn[i].d_val; // DT_STRSZ
        }

        if (dynstr_vaddr && dynstr_size)
        {
            uint64_t offset = vaddr_to_offset(out, dynstr_vaddr);
            dynstr = (char *)&binary[offset];
        }

        //DT_NEEDED

        int needed_count = 0;
        for (int i = 0; i < dyn_count; i++)
            if (dyn[i].d_tag == 1) needed_count++;

        out->needed_libs.count = needed_count;
        out->needed_libs.needed = cos_malloc(needed_count * sizeof(char *));

        int idx = 0;
        for (int i = 0; i < dyn_count; i++)
        {
            if (dyn[i].d_tag == 1)
            { // DT_NEEDED
                uint32_t name_offset = dyn[i].d_val;
                if (dynstr && name_offset < dynstr_size)
                {
                    out->needed_libs.needed[idx++] = dynstr + name_offset;
                }
            }
        }
    }

    bin_file_data->entry_point = out->header.e_entry;
    bin_file_data->bin_load_address = 0;
    bin_file_data->stack_size = 0x1000 * 10;
    bin_file_data->heap_size = 0x1000;
    bin_file_data->number_of_sections = out->header.e_shnum;
    bin_file_data->sections = cos_malloc((out->header.e_shnum + 1) * sizeof(BinFileSection_t));
    memset(bin_file_data->sections, 0, (out->header.e_shnum + 1) * sizeof(BinFileSection_t));

    uint64_t symtab_vaddr = 0;
    uint64_t symtab_size  = 0;
    uint64_t rela_vaddr = 0;
    uint64_t rela_size  = 0;

    uint8_t *symtab = NULL;
    uint8_t *rela = NULL;

    for (int i = 0; i < out->header.e_shnum; ++i)
    {
        if (!cos_strcmp((char *)out->section_names + out->section_headers[i].sh_name, ".got.plt"))
        {
            bin_file_data->linkage_table_pointer = out->section_headers[i].sh_addr;
        }
        if (!cos_strcmp((char *)out->section_names + out->section_headers[i].sh_name, ".dynsym"))
        {
            symtab_size = out->section_headers[i].sh_size;
            symtab_vaddr = out->section_headers[i].sh_addr;
        }
        if (!cos_strcmp((char *)out->section_names + out->section_headers[i].sh_name, ".rela.plt"))
        {
            rela_size = out->section_headers[i].sh_size;
            rela_vaddr = out->section_headers[i].sh_addr;
        }
        if (!cos_strcmp((char *)out->section_names + out->section_headers[i].sh_name, ".strtab"))
        {
            if (!dyn)
            {
                dynstr_size = out->section_headers[i].sh_size;
                dynstr_vaddr = out->section_headers[i].sh_addr;
            }
        }
        bin_file_data->sections[i].size = out->section_headers[i].sh_size;
        bin_file_data->sections[i].offset = out->section_headers[i].sh_offset;
        bin_file_data->sections[i].address = out->section_headers[i].sh_addr;
    }

    if (symtab_vaddr && symtab_size)
    {
        uint64_t offset = vaddr_to_offset(out, symtab_vaddr);
        symtab = &binary[offset];
    }

    if (rela_vaddr && rela_size)
    {
        uint64_t offset = vaddr_to_offset(out, rela_vaddr);
        rela = &binary[offset];
        bin_file_data->imported_libraries = cos_malloc((rela_size / sizeof(ElfRela) + 1) * sizeof(BinFileImports_t));
        memset(bin_file_data->imported_libraries, 0, (rela_size / sizeof(ElfRela) + 1) * sizeof(BinFileImports_t));
    }

    if (dynstr_vaddr && dynstr_size)
    {
        uint64_t offset = vaddr_to_offset(out, dynstr_vaddr);
        dynstr = (char *)&binary[offset];
    }

    uint64_t j = 0;
    for (uint64_t i = 0; i < rela_size; i += sizeof(ElfRela))
    {
        ElfRela *entry = (ElfRela *)(rela + i);
        char *name = dynstr + ((ElfSym *)(symtab + (entry->r_info >> 32) * sizeof(ElfSym)))->st_name;
        bin_file_data->imported_libraries[j].first_thunk = entry->r_offset;
        bin_file_data->imported_libraries[j].name = cos_malloc(cos_strlen(name) + 1);
        cos_memcpy(bin_file_data->imported_libraries[j].name, name, cos_strlen(name) + 1);
        bin_file_data->imported_libraries[j].required_functions = NULL;
        ++j;
    }

    cos_free(dyn);
    cos_free(out->needed_libs.needed);
    cos_free(out->program_headers);
    cos_free(out->section_headers);
    cos_free(out);

    return bin_file_data;
}
