# Firmware update

The sensor has been in the cellar for a year, and its maker finds an error in
the firmware, the program of the device. Nobody wants to go there with a cable.
The new firmware must therefore take the same way as the messages, through
gateways that nobody trusts.

A message transports about 500 bytes with the Courier library, but a firmware image has
several hundred kilobytes. And an error has worse results than with a measured
value. A wrong image could make the device useless or give it to an attacker.
The update therefore needs two things more than a message: a way for large data
and several checks.

## Who may give a device new firmware

The server delivers the firmware, but Courier does not permit it to decide about
the content. Otherwise an attacker who takes over the server would also control
all devices. For this reason the maker signs each release with a key that the
server does not have.

There are two such keys, because two different programs do a check:

| Key | Signs | Who checks it |
|-----|-------|---------------|
| Author key | The *manifest*, a short description of the release | Courier in the device, before the download |
| Boot key | The image | MCUboot, before it starts the image |

MCUboot is the bootloader. This is a small program that starts before the
firmware and selects the image. It does its check also when an image came into
the device in another way.

The public parts of both keys are in the device from the factory. The maker
keeps the private parts, not on the server and best on a computer without a
network connection.

## The way of an image

1. The maker builds the image, signs it and describes it in a manifest. The
   manifest contains the hash of the image, the product and a sequence number
   that increases with each release. A hash is a short number that changes when
   the data changes.
2. The server offers the release to the device. This offer is a normal encrypted
   request.
3. The device checks the signature, the product and the sequence number. If one
   is wrong, it refuses the offer and downloads nothing.
4. The device loads the image in blocks of 4 KB through any gateway. The image
   is encrypted, and the key was in the offer. Therefore the gateway cannot read
   it.
5. The device compares the hash of each block and at the end the hash of the
   complete image.
6. The device asks MCUboot for a trial of the new image and restarts.

The old image still exists after step 6, because the device has two places for
an image, called *slots*. MCUboot exchanges their content. This is the basis for
the way back.

## When the new image fails

A correct signature shows who made the image. It does not show that the image
works. So the new image starts only for a trial, called the *trial boot*, and
must confirm itself.

The developer writes a self-test for this. It should examine the functions
without which the device cannot do its work or cannot get another update. If the
test is successful, the image confirms itself and stays.

If the test is not successful, the device restarts, and MCUboot puts the old
image back. The same must happen when the new image hangs and never gets to its
test. For this case a timer runs. It restarts the device after 330 seconds
without a confirmation.

The device then reports the result to the server. The test server prints each
report as a word and a number, for example `state 7 (RolledBack)`. The last
column of this table has the number in parentheses:

| What happens | Result | Report to the server |
|--------------|--------|----------------------|
| Wrong signature or wrong product | No download, the old image continues | Rejected (8) |
| Sequence number too low | No download, the old image continues | Rejected (8) |
| The connection breaks off in the download | The device keeps the checked blocks and continues with a later connection | Loading (2) |
| The loaded image does not agree with the hash in the manifest | No restart, the old image continues | Rejected (8) |
| The self-test fails | The old image returns | Rolled back (7) |
| The new image hangs or does not start | The old image returns, at the latest after the timer | Rolled back (7) |
| The self-test is successful | The new image stays | Confirmed (6) |

There is no way back after the confirmation. If the self-test misses an error,
only a new release with a higher number helps. The quality of this test thus
decides how safe an update is.

A gateway can also refuse to transport the image. The device cannot detect this.
The server sees it only because the reports of the device do not arrive.

## How long it takes

In the test with the Thingy:53 and the Raspberry Pi 3B, the transfer ran at
about 2 KB per second. An image of about 430 KB needs about 4 minutes at this
rate.

A connection with a transfer ends after 120 seconds at the latest, so an image
of this size needs more than one connection. Between two connections to the same
gateway there can be a pause of 60 seconds. The device permits four connections
with a transfer in one hour.

## What was tested

On the Thingy:53, a signed update over real Bluetooth was successful. In a
second test the new image did not confirm itself, and the old image came back
automatically. The simulation also tests wrong signatures, changed images and
images that hang.

Nobody interrupted the power during an update on a real device. MCUboot is
designed for a loss of power while it exchanges the slots, but this project has
no test for it. The three critical moments are the writing of the second slot,
the request to MCUboot and the exchange.

Therefore keep a cable connection available for each device in your tests.

The format of the manifest is not final either. It follows SUIT, a planned
internet standard for the description of firmware. SUIT is not published in its
final form, so a later version of Courier can need a different manifest.

## Do your first update

The Courier library for Zephyr verifies an update, but it has no code for the flash
memory and the bootloader. The Dovecave SDK
(`dovecave-zephyr-sdk`) adds them on top of the library. Its sample `fw_update`
contains all parts. Start with the simulation,
because an error in it damages no device. The simulation has a finished test for
the update. It needs the container from the
[quick start of the Dovecave SDK](https://github.com/dovecave-io/dovecave-zephyr-sdk#quick-start)
and about five minutes:

```
docker exec dovecave-sdk /courier-ws/dovecave-zephyr-sdk/scripts/test-samples.sh update
```

The test does everything by itself. It creates the keys, the images and the
releases, offers them to the device and runs MCUboot. One of the images fails its
self-test, so you also see the return to the old image. At the end it prints a
line that starts with `PASS`. The steps are in its log:

```
docker exec dovecave-sdk grep ^ok /cache/dovecave-build/system-update.log
```

You cannot offer a release of your own in the simulation. The images of the test
contain random data behind a correct signature, and `demo.sh fw_update` does not
run MCUboot after a restart. The first release that you make yourself is thus for
a board.

### On an nRF54L15 DK

The build of these images was tested, but nobody has run them on this board yet.
The steps use the container again, and they continue from the page
[First device](first-device.md). Do them in the directory `courier-ws`, unless a
step says something else.

First the board needs a bootloader and a firmware that can receive an update.

1. Build both:

   ```
   docker exec dovecave-sdk /courier-ws/dovecave-zephyr-sdk/scripts/build-sample.sh fw_update nrf54l15
   ```

   The script also creates an author key and a boot key for tests, if they do not
   exist. They stay in the storage of the container, in `/cache/dovecave-build/keys`.
   Each later build uses the same keys.

2. Copy the two files out of the container:

   ```
   docker cp dovecave-sdk:/cache/dovecave-build/fw_update-nrf54l15/mcuboot/zephyr/zephyr.hex mcuboot.hex
   docker cp dovecave-sdk:/cache/dovecave-build/fw_update-nrf54l15/fw_update/zephyr/zephyr.signed.hex fw_update.hex
   ```

3. Write them to the board. The first command erases the chip with its old keys.
   The option in the third command prevents that `nrfutil` erases the bootloader
   again:

   ```
   nrfutil device recover
   nrfutil device program --firmware mcuboot.hex
   nrfutil device program --firmware fw_update.hex --options chip_erase_mode=ERASE_NONE
   nrfutil device reset
   ```

4. Give the device its keys as in steps 7 to 10 of
   [First device](first-device.md#build-and-flash). Wait until its state is
   `ready`.

The board now runs release 1. The next release must have higher numbers,
otherwise the device refuses it.

5. In `dovecave-zephyr-sdk/samples/fw_update`, set `PATCHLEVEL = 1` in the file
   `VERSION` and `CONFIG_DOVECAVE_FW_SEQUENCE=2` in the file `prj.conf`.

6. Repeat step 1. The container reads your changed files.

7. Sign the image with the author key, and copy the release out of the container.
   The build has already put the tool `courier-suit-tool` into the container:

   ```
   docker exec dovecave-sdk /cache/dovecave-build/host/debug/courier-suit-tool release \
       --key /cache/dovecave-build/keys/author.pem --sequence 2 \
       --image /cache/dovecave-build/fw_update-nrf54l15/fw_update/zephyr/zephyr.signed.bin \
       --vendor 0e4c8a7ab1d24f0d9f3de9c1a5b76210 --class 5d1f3b2c6a7848e2a0b94c1d8e7f6031 \
       --out /cache/release-2
   docker cp dovecave-sdk:/cache/release-2 courier/release-2
   ```

   The values after `--vendor` and `--class` are the examples from `prj.conf`.
   The result is the directory `release-2` with the manifest and the encrypted
   image.

8. Offer the release in the terminal of the test server, which you started in
   the directory `courier`:

   ```
   /offer release-2
   ```

The server prints the states of the table above. At first the state is Accepted,
then Loading. After that the device restarts for the trial boot, and at the end
the state is Confirmed.

If you want to build with your own tools, use
[the guide of the sample](https://github.com/dovecave-io/dovecave-zephyr-sdk/blob/main/samples/fw_update/README.md).

[Firmware update in the Dovecave SDK](https://github.com/dovecave-io/dovecave-zephyr-sdk/blob/main/docs/firmware-update.md)
describes the settings of a product. The exact format is in the
[specification](../spec.md#appendix-a-firmware-update-profile-optional).

The update shows that Courier trusts neither the gateway nor, in this one point,
the server. The next page puts all these borders together:
[Security](security.md).
