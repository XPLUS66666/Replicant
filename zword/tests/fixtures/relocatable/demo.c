/* Source of the relocatable test objects (see build.sh). */
extern int puts(const char *text);
extern void *malloc(__SIZE_TYPE__ size);
extern int external_counter;
extern void report_value(int value);

int shared_total;
static int hidden_state = 7;

static int scale(int value)
{
    return value * hidden_state + 3;
}

int add_scaled(int left, int right)
{
    report_value(left);
    return scale(left) + right + external_counter;
}

static int square(int value) { return value * value; }
static int negate(int value) { return -value; }

int (*const operations[2])(int) = { square, negate };

int apply(int which, int value)
{
    shared_total += value;
    return operations[which & 1](value);
}

const char *greeting(void)
{
    puts("hello from demo");
    return "demo";
}

void *make_buffer(__SIZE_TYPE__ size)
{
    void *buffer = malloc(size);
    if (!buffer)
        puts("out of memory");
    return buffer;
}
