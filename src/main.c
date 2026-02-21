////////////////////////
//
//  Created: Oct 30 2025
//  File: main.c
//
////////////////////////

#include "headers.h"
#include "parse.h"
#include <stdlib.h>
//#include <stdio.h>

void free_elf(ElfFile *elf)
{
    if (!elf)
        return;
    if (elf->program_headers) {
        free(elf->program_headers);
        elf->program_headers = NULL;
    }
    if (elf->section_headers) {
        free(elf->section_headers);
        elf->section_headers = NULL;
    }
    if (elf->section_names) {
        free(elf->section_names);
        elf->section_names = NULL;
    }
    if (elf->needed_libs.needed) {
        for (int i = 0; i < elf->needed_libs.count; i++) {
            if (elf->needed_libs.needed[i]) {
                free(elf->needed_libs.needed[i]);
                elf->needed_libs.needed[i] = NULL;
            }
        }
        free(elf->needed_libs.needed);
        elf->needed_libs.needed = NULL;
    }
    elf->needed_libs.count = 0;
}

int main(int , char **argv)
{
    ElfFile file;

    parse_elf(argv[1], &file);
    //printf("List of libraries needed:\n");
    //for (int i = 0; i < file.needed_libs.count; i++)
    //    printf("  - %s\n", file.needed_libs.needed[i]);
    free_elf(&file);
    return 0;
}
