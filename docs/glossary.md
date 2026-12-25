# Glossary

The pages of this directory use one word for each thing. The reference documents,
the programs and the code sometimes use another one. The column on the right of
the first table has this other word. The second table explains the words that
appear mainly in the guides of the library and in the specification.

## Terms of these pages

| Term | Meaning | Also |
|------|---------|------|
| Advertisement | Short radio signal that a Bluetooth device repeats so that others find it | |
| Answer | Encrypted reply of the receiver. Only an answer ends a message or a request. | Response |
| Author key | Key of the maker that signs the manifest of a release | |
| Bluetooth Low Energy | Radio standard with a short range and a low use of energy | BLE |
| Boot key | Key of the maker that signs an image for the bootloader | |
| Bootloader | Small program that starts before the firmware and selects the image. Here: MCUboot. | |
| Common keys | Keys that the device and the server share after a key exchange | Context set |
| Credential | Public key with a name and an identifier. It is not secret. | `CRED_I` of the device, `CRED_R` of the server |
| Device | Thing with Bluetooth that sends messages to its server, for example a sensor | |
| EDHOC | Internet standard for the key exchange | |
| Firmware | The program of a device | |
| Freshness | Largest permitted age of a request. The device decides on it with a random value that the server must repeat. | Echo, `ECHO_LIFETIME`. Some guides call the random value a challenge. |
| Gateway | Computer near the device that carries messages. It has no keys. | |
| Hash | Short number that is calculated from data and changes when the data changes | Digest |
| Identifier | Value in the advertisement that changes every 15 minutes. Only the server knows which device it belongs to. | EID |
| Identity | Pair of keys and name of a device | |
| Image | File with the complete firmware | |
| Key exchange | Messages with which the device and the server prove who they are and create common keys | Handshake, EDHOC |
| Manifest | Signed description of a release: product, sequence number, hash of the image | SUIT envelope |
| MCUboot | Open-source bootloader. The Dovecave SDK uses it for the firmware update | |
| Message | Encrypted data that the device sends to its server | Uplink |
| Offer | Request of the server to install a release | `fw-offer` |
| OSCORE | Internet standard for the encryption of the messages | |
| Path | Name that tells the receiver what a message or a request is about, for example `temp` | Uri-Path |
| Provisioning | Step in which a device gets its identity and its server | |
| Release | Image with its manifest and the key for its encryption | |
| Request | Encrypted data that the server sends to a device to read or change something | Downlink |
| Self-test | Function of the application that decides whether a new image stays | `self_test` |
| Sequence number | Number of a release. It increases with each release. | |
| Server | Computer that receives the messages of its devices and sends them requests | |
| Slot | Place for one image in the flash memory. A device has two. | |
| SUIT | Planned internet standard for the description of firmware. The manifest follows it. | |
| Trial boot | First start of a new image. Without a confirmation the old image returns. | |
| Virtual device | Device code inside the test gateway, without a radio | |
| Zephyr | Open operating system for microcontrollers | |

## Terms of the library and the specification

CoAP comes first, because several other words belong to it. You do not have to
learn CoAP for Courier. It is sufficient to know that each message has a method,
a path and a content, and that each answer has a code.

| Term | Meaning |
|------|---------|
| CoAP | Internet standard for short messages between small devices. It is similar to HTTP. Courier uses its message format. |
| Method | What the sender wants: `GET` reads a value, `PUT` sets a value, `POST` gives data or starts an action. The functions of the library send a `POST` if you do not select another method. |
| Code | Result in an answer. 2.xx is a success, 4.xx is an error in the request, 5.xx is an error of the receiver. 2.04 means "changed", 2.05 means "here is the content". |
| Resource | A path on the device together with the function that executes its requests |
| CBOR | Compact binary format for data, with the same purpose as JSON |
| Client | The part of the library with which an application works, `courier/client.h` |
| Subject | Name of a device in its credential, for example `sensor-1` |
| Binding | The connection of a device to one server: name, credential and common keys. The client uses one. |
| Claim | Procedure in which an owner with a secret code gives the device a new server |
| Record | Small piece of data that an application stores permanently in the device |
| GATT | The part of Bluetooth Low Energy with which connected devices exchange values |
| Nonce | Number that must be different for each encryption with the same key. A repetition breaks the encryption. |
| NVS, ZMS | Two storage systems of Zephyr for small records in the flash memory. The library uses NVS. |
| RRAM | Permanent memory of the nRF54L15. It needs no erase before a write, in contrast to flash. |
| KMU, TF-M | Protection for keys in a chip: a hardware unit of Nordic and a separate secure firmware. The library uses neither. |
| Kconfig | The system with which Zephyr sets options. An application writes them into `prj.conf`. |
| Devicetree, overlay | Description of the hardware for Zephyr, and a file that changes it for one application |
| Sysbuild | Tool of Zephyr that builds the bootloader together with the application |
| `native_sim` | Board name for the simulation. The application runs as a Linux program. |
