// Turns LeakSanitizer off at build time for every fuzz and standalone binary (SPEC §6.2 item 15).
extern "C" int __lsan_is_turned_off() { return 1; }
