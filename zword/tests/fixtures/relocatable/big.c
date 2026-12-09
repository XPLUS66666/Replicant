extern void report(int value);
static char big_table[3UL << 30];
int touch(int i)
{
    report(i);
    big_table[i] = 1;
    return big_table[i + 1];
}
