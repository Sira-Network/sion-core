//! `LiFePO4` (`3.2V` single-cell solar MPPT) voltage hysteresis power governor.

/// Operating power profile selected from live `LiFePO4` cell millivolts & solar PV input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolarPowerMode {
    /// `>= 3220 mV` (or active solar MPPT charging `>= 3150 mV`): Full continuous RX + 1-hop mesh repeater.
    FullRepeaterAndCad,
    /// `3020..3220 mV`: Conserves battery during monsoon cloud cover; bridges local UART/captive tickets, disables 1-hop repeating.
    DutyCycledBridgeNoRepeat,
    /// `< 2950 mV` brownout protection: Puts SX1262 into `< 1.2 uA` warm sleep; wakes only for urgent statutory SLA breaches.
    EmergencyBreachOnlyDeepSleep,
}

#[derive(Debug, Clone)]
pub struct LiFePo4PowerGovernor {
    mode: SolarPowerMode,
}

impl Default for LiFePo4PowerGovernor {
    fn default() -> Self {
        Self::new()
    }
}

impl LiFePo4PowerGovernor {
    pub const fn new() -> Self {
        Self {
            mode: SolarPowerMode::FullRepeaterAndCad,
        }
    }

    #[inline]
    pub const fn mode(&self) -> SolarPowerMode {
        self.mode
    }

    /// Evaluates battery millivolts (`2500..=3650 mV` `LiFePO4` curve) with `70 mV` upward
    /// hysteresis so the SX1262 does not oscillate at dusk/dawn.
    pub fn update_telemetry(&mut self, lifepo4_mv: u16, solar_pv_charging: bool) -> SolarPowerMode {
        self.mode = match self.mode {
            SolarPowerMode::FullRepeaterAndCad => {
                if lifepo4_mv < 2_950 {
                    SolarPowerMode::EmergencyBreachOnlyDeepSleep
                } else if lifepo4_mv < 3_150 && !solar_pv_charging {
                    SolarPowerMode::DutyCycledBridgeNoRepeat
                } else {
                    SolarPowerMode::FullRepeaterAndCad
                }
            }
            SolarPowerMode::DutyCycledBridgeNoRepeat => {
                if lifepo4_mv < 2_950 {
                    SolarPowerMode::EmergencyBreachOnlyDeepSleep
                } else if lifepo4_mv >= 3_220 || (solar_pv_charging && lifepo4_mv >= 3_150) {
                    SolarPowerMode::FullRepeaterAndCad
                } else {
                    SolarPowerMode::DutyCycledBridgeNoRepeat
                }
            }
            SolarPowerMode::EmergencyBreachOnlyDeepSleep => {
                // Require 3050 mV recovery hysteresis before exiting brownout sleep
                if lifepo4_mv >= 3_220 {
                    SolarPowerMode::FullRepeaterAndCad
                } else if lifepo4_mv >= 3_050 {
                    SolarPowerMode::DutyCycledBridgeNoRepeat
                } else {
                    SolarPowerMode::EmergencyBreachOnlyDeepSleep
                }
            }
        };
        self.mode
    }
}
