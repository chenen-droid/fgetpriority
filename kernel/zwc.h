// SPDX-License-Identifier: GPL-2.0-only
/* Modified by chenen-droid, 2026 (fgetpriority-next fork). */
/*
 * Zero-width character (Default_Ignorable_Code_Point) path guard.
 */
#pragma once

#include "fgp_policy_uapi.h"

int fgp_zwc_set_layout(const struct fgp_layout *layout);
unsigned int fgp_zwc_state(void);
