/* Original no-op callbacks keep the fixture's ELF init and fini shapes. */
__attribute__((section(".init"))) void _init(void) {}
__attribute__((section(".fini"))) void _fini(void) {}

static void zw_fixture_init(void) {}

__attribute__((used, section(".init_array")))
static void (*const zw_init_slot)(void) = zw_fixture_init;
