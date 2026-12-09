extern void report(int value);
static char big_table[200UL << 20];
int touch(int i)
{
    report(i);
    big_table[i] = 1;
    return big_table[i + 1];
}
