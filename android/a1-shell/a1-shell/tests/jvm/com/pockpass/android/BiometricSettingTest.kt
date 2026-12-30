// Unit tests for the run-19 biometric setting's stored-value rule.
//
// The Context halves of `BiometricSetting` (required/store) are SharedPreferences calls with no
// decision in them, so like `RelaySettingsTest` this file tests the grammar instead: what a stored
// string means. The rule under test is the one a security setting must have - only an explicit
// "false" turns the gate off, and everything unreadable leaves it on, because a setting that
// cannot be read is not a permission.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BiometricSettingTest {
    @Test
    fun nothingStoredMeansTheGateIsOn() {
        assertTrue(BiometricSetting.decode(null))
        assertTrue(BiometricSetting.decode(""))
    }

    @Test
    fun onlyAnExplicitFalseTurnsTheGateOff() {
        assertFalse(BiometricSetting.decode("false"))
    }

    @Test
    fun anUnreadableValueLeavesTheGateOn() {
        // A corrupt prefs value, a future spelling, or a hand-edited file is not a permission. The
        // gate defaults to the M2b-5 rule whenever the stored value does not plainly say "off".
        assertTrue(BiometricSetting.decode("true"))
        assertTrue(BiometricSetting.decode("False"))
        assertTrue(BiometricSetting.decode("FALSE"))
        assertTrue(BiometricSetting.decode("0"))
        assertTrue(BiometricSetting.decode("off"))
        assertTrue(BiometricSetting.decode("garbage"))
    }

    @Test
    fun encodeRoundTripsThroughDecode() {
        assertTrue(BiometricSetting.decode(BiometricSetting.encode(true)))
        assertFalse(BiometricSetting.decode(BiometricSetting.encode(false)))
        assertEquals("true", BiometricSetting.encode(true))
        assertEquals("false", BiometricSetting.encode(false))
    }

    @Test
    fun theDefaultIsNamedAndIsOn() {
        // The constant and the decode rule must agree: a reader of either should reach the same
        // answer for a phone that has never been asked.
        assertTrue(BiometricSetting.DEFAULT_REQUIRED)
        assertEquals(BiometricSetting.DEFAULT_REQUIRED, BiometricSetting.decode(null))
    }
}