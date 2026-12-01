#pragma once

#include <string>

// Execute a PowerShell command using a reusable runspace
std::string RunPowerShell(const std::string& command);

// Release the PowerShell runspace
void ClosePowerShell();
