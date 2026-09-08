#include <stdio.h>
#include <string.h>
#include "util.h"

struct Buffer {
    char data[256];
};

int add(int a, int b) {
    return a + b;
}

void run(const char *input) {
    char buf[64];
    strcpy(buf, input);
    system(buf);
    printf("%s\n", buf);
}
