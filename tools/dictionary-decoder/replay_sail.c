/* SPDX-License-Identifier: Apache-2.0 */

#include "decode_sail.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void model_init(void);
void model_fini(void);

int main(void)
{
    model_init();
    lbits bundle;
    CREATE(lbits)(&bundle);
    bundle.len = 128;

    size_t row = 0;
    int status = EXIT_SUCCESS;
    char line[128];
    while (fgets(line, sizeof line, stdin) != NULL) {
        ++row;
        char hex[33];
        unsigned int entry = 0;
        unsigned int trap = 0;
        uint32_t word = 0;
        unsigned int occupied = 0;
        char extra = '\0';
        const int fields = sscanf(line, "%32[0-9a-f] %1x %1x %8" SCNx32 " %1x %c",
                                  hex, &entry, &trap, &word, &occupied, &extra);
        if (fields != 5 || strlen(hex) != 32 || strchr(line, '\n') == NULL ||
            entry > 7 || trap > 1 || occupied > 2 || mpz_set_str(*bundle.bits, hex, 16) != 0) {
            fprintf(stderr, "Malformed dictionary vector at row %zu\n", row);
            status = EXIT_FAILURE;
            break;
        }
        if (!check_dictionary_vector(bundle, entry, trap != 0, word, occupied)) {
            fprintf(stderr, "Sail disagrees with dictionary vector at row %zu: %s", row, line);
            status = EXIT_FAILURE;
            break;
        }
    }
    if (ferror(stdin) || row == 0) {
        fputs("No readable dictionary vectors\n", stderr);
        status = EXIT_FAILURE;
    }
    KILL(lbits)(&bundle);
    model_fini();
    if (status == EXIT_SUCCESS) {
        printf("Sail matched %zu dictionary vectors\n", row);
    }
    return status;
}
