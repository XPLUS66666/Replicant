/* A kernel-module-like object: kernel code model, init/exit text sections. */
extern int printk(const char *format, ...);
extern unsigned long jiffies;

static int counter;

__attribute__((section(".init.text"))) int demo_init(void)
{
    counter = (int)jiffies;
    printk("demo loaded %d\n", counter);
    return 0;
}

__attribute__((section(".exit.text"))) void demo_exit(void)
{
    printk("demo unloaded %d\n", counter);
}

int demo_query(int index)
{
    static const int table[4] = { 3, 1, 4, 1 };
    return table[index & 3] + counter;
}
