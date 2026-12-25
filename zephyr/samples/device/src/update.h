/* SPDX-License-Identifier: Apache-2.0 */
#ifndef UPDATE_H_
#define UPDATE_H_

#ifdef CONFIG_COURIER_FW_UPDATE
/* Sets the trust anchors. Call it before courier_start. */
void update_init(void);
/* Tests a new image in its first boot and reports the result. Call it after courier_start. */
void update_test_new_image(void);
/* For the tests on native_sim: blocks for ever with the option -hang_start. */
void update_test_hang(void);
#else
static inline void update_test_hang(void)
{
}
static inline void update_init(void)
{
}
static inline void update_test_new_image(void)
{
}
#endif

#endif
