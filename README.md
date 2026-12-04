# CPU Feature Vulnerability Check

## Purpose

`Check-CPUVuln.ps1` checks a Windows computer for four CPU features:

- AVX512F
- AVX512BW
- AVX512VBMI
- BMI2

The script reports `VULNERABLE hardware!` only when the CPU supports all four features. It reports `Unaffected hardware!` when one or more features are not present.

This script checks CPU hardware features only. It does not test whether Windows or an application can use these features.

## Requirements

Use the script on a computer that meets these requirements:

- 64-bit Windows
- 64-bit Windows PowerShell 5.1
- An x64 processor that supports the CPUID instruction

The script does not require PowerShell 7.

## Security Notice

The script uses `VirtualAlloc` to create a small executable memory area. It uses this memory area to run the CPUID instruction.

Some endpoint detection and response software can identify this action as suspicious. Test the script in a safe test environment before you use it on production computers.

The script does not change CPU settings. It does not change Windows settings. It does not write data to the registry.

## Run the Script

1. Open 64-bit Windows PowerShell 5.1.
2. Change to the directory that contains the script.
3. Run this command:

```powershell
.\Check-CPUVuln.ps1
```

If the Windows execution policy prevents the script from running, use an approved method from your organization. For a temporary process-level change, an administrator can use:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\Check-CPUVuln.ps1
```

The execution policy change applies only to the current PowerShell process.

## Output

The script shows the result for each required CPU feature.

Example when all four features are present:

```text
AVX512F    : True
AVX512BW   : True
AVX512VBMI : True
BMI2       : True

: VULNERABLE hardware!
```

Example when one or more features are not present:

```text
AVX512F    : False
AVX512BW   : False
AVX512VBMI : False
BMI2       : True

: Unaffected hardware!
```

## Result Logic

The script uses CPUID leaf 7 and subleaf 0. It checks these processor register bits:

| Feature | Register | Bit |
|---|---:|---:|
| AVX512F | EBX | 16 |
| AVX512BW | EBX | 30 |
| AVX512VBMI | ECX | 1 |
| BMI2 | EBX | 8 |

The result is `VULNERABLE hardware!` only when all four checks return `True`.

## Exit Behavior

The current script writes the result to the PowerShell output stream. It does not set a special process exit code for the vulnerability result.

If another tool must read the result, update the script to return a defined exit code. For example:

- Exit code `0`: Unaffected hardware
- Exit code `1`: Vulnerable hardware
- Exit code `2`: Script error or unsupported environment

Do not add exit codes until the calling process and its requirements are clear.

## Troubleshooting

### The script requires 64-bit Windows PowerShell

Start this executable:

```text
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

Do not use the 32-bit PowerShell executable in `C:\Windows\SysWOW64`.

To confirm the process type, run:

```powershell
[Environment]::Is64BitProcess
```

The result must be `True`.

### Add-Type reports that the type already exists

Run the script in a new PowerShell session. The script normally checks for the existing `CpuId` type before it calls `Add-Type`.

### Endpoint security blocks the script

Do not disable endpoint security. Save the detection details and contact the security team. Explain that the script allocates executable memory to run the CPUID instruction.

### A signed Int32 value cannot convert to UInt32

CPUID registers are 32-bit values. Windows PowerShell can read a register value as a negative signed integer when bit 31 is set.

The script must reinterpret the bits with `System.BitConverter`. It must not use a direct cast such as:

```powershell
$EBX = [uint32]$CpuId7[1]
```

Use this method:

```powershell
$EBX = [BitConverter]::ToUInt32(
    [BitConverter]::GetBytes([int32]$CpuId7[1]),
    0
)
```

Use the same method for ECX and other CPUID register values that require an unsigned representation.

## Limitations

- The script supports only a 64-bit PowerShell process.
- The script checks CPU feature bits. It does not run AVX-512 instructions.
- A virtual machine can show CPU features that the hypervisor exposes to the guest. The result can differ from the physical host.
- Firmware, hypervisor, or operating-system settings can prevent software from using a CPU feature even when CPUID reports the feature.
- The word `VULNERABLE` describes the condition defined by this check. It does not prove that the computer can be exploited.

## Files

- `Check-CPUVuln.ps1`: Performs the CPU feature check.
- `README.md`: Provides requirements, instructions, and troubleshooting information.

## Version History

### 1.1
- Added project documentation.
