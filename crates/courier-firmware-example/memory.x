/* Example values: 1 MiB flash and 256 KiB RAM. Change them for the board. */
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 1024K
  RAM : ORIGIN = 0x20000000, LENGTH = 256K
}
