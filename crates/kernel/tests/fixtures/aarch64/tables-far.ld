/* Puts `.far` 64 MiB above where the image starts, in a segment of its own. */
SECTIONS
{
  .far 0x5000000 : AT(0x5000000) { *(.far) }
}
INSERT AFTER .bss;
