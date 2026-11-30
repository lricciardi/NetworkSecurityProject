// sha256.h - our own SHA-256 (FIPS 180-4), no outside crypto libraries
#pragma once
#include "common.h"

Bytes sha256(const Bytes& data);
