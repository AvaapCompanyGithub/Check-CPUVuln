#requires -Version 5.1

<#
.SYNOPSIS
    Checks the CPU for AVX512F, AVX512BW, AVX512VBMI, and BMI2.

.DESCRIPTION
    Windows PowerShell 5.1 does not provide the modern
    System.Runtime.Intrinsics.X86 classes.

    This script executes the CPUID instruction directly and checks:

        AVX512F    CPUID.(EAX=07H, ECX=0):EBX[16]
        AVX512BW   CPUID.(EAX=07H, ECX=0):EBX[30]
        AVX512VBMI CPUID.(EAX=07H, ECX=0):ECX[1]
        BMI2       CPUID.(EAX=07H, ECX=0):EBX[8]

    The system is reported as VULNERABLE only when all four
    CPU features are present.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not [Environment]::Is64BitProcess) {
    throw 'This script requires 64-bit Windows PowerShell.'
}

$TypeDefinition = @'
using System;
using System.Runtime.InteropServices;

public static class CpuId
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void CpuIdDelegate(
        int leaf,
        int subleaf,
        IntPtr output
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAlloc(
        IntPtr lpAddress,
        UIntPtr dwSize,
        uint flAllocationType,
        uint flProtect
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFree(
        IntPtr lpAddress,
        UIntPtr dwSize,
        uint dwFreeType
    );

    private const uint MEM_COMMIT  = 0x1000;
    private const uint MEM_RESERVE = 0x2000;
    private const uint MEM_RELEASE = 0x8000;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;

    public static int[] Execute(int leaf, int subleaf)
    {
        /*
         * Windows x64 calling convention:
         *
         * RCX = leaf
         * RDX = subleaf
         * R8  = pointer to output buffer
         *
         * CPUID returns:
         * EAX, EBX, ECX, EDX
         *
         * RBX is nonvolatile under the Windows x64 ABI,
         * so it must be preserved.
         */

        byte[] code = new byte[]
        {
            0x53,                         // push rbx
            0x49, 0x89, 0xD1,             // mov r9, rdx
            0x89, 0xC8,                   // mov eax, ecx
            0x44, 0x89, 0xC9,             // mov ecx, r9d
            0x0F, 0xA2,                   // cpuid
            0x41, 0x89, 0x00,             // mov [r8], eax
            0x41, 0x89, 0x58, 0x04,       // mov [r8+4], ebx
            0x41, 0x89, 0x48, 0x08,       // mov [r8+8], ecx
            0x41, 0x89, 0x50, 0x0C,       // mov [r8+12], edx
            0x5B,                         // pop rbx
            0xC3                          // ret
        };

        IntPtr executableMemory = VirtualAlloc(
            IntPtr.Zero,
            (UIntPtr)code.Length,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE
        );

        if (executableMemory == IntPtr.Zero)
        {
            throw new System.ComponentModel.Win32Exception(
                Marshal.GetLastWin32Error(),
                "VirtualAlloc failed."
            );
        }

        IntPtr output = Marshal.AllocHGlobal(16);

        try
        {
            Marshal.Copy(code, 0, executableMemory, code.Length);

            CpuIdDelegate cpuid =
                (CpuIdDelegate)Marshal.GetDelegateForFunctionPointer(
                    executableMemory,
                    typeof(CpuIdDelegate)
                );

            cpuid(leaf, subleaf, output);

            int[] registers = new int[4];

            registers[0] = Marshal.ReadInt32(output, 0);
            registers[1] = Marshal.ReadInt32(output, 4);
            registers[2] = Marshal.ReadInt32(output, 8);
            registers[3] = Marshal.ReadInt32(output, 12);

            return registers;
        }
        finally
        {
            Marshal.FreeHGlobal(output);
            VirtualFree(executableMemory, UIntPtr.Zero, MEM_RELEASE);
        }
    }
}
'@

if (-not ('CpuId' -as [type])) {
    Add-Type -TypeDefinition $TypeDefinition
}


# --------------------------------------------------------------------------
# First determine the highest CPUID leaf supported by the processor.
# --------------------------------------------------------------------------

$CpuId0 = [CpuId]::Execute(0, 0)
$MaximumLeaf = [uint32]$CpuId0[0]

if ($MaximumLeaf -lt 7) {

    Write-Host 'AVX512F    : False'
    Write-Host 'AVX512BW   : False'
    Write-Host 'AVX512VBMI : False'
    Write-Host 'BMI2       : False'
    Write-Host
    Write-Host ': Unaffected hardware!'

    return
}


# --------------------------------------------------------------------------
# Query CPUID leaf 7, subleaf 0.
#
# Array positions:
#
#   [0] = EAX
#   [1] = EBX
#   [2] = ECX
#   [3] = EDX
# --------------------------------------------------------------------------

$CpuId7 = [CpuId]::Execute(7, 0)

$EBX = [BitConverter]::ToUInt32(
    [BitConverter]::GetBytes([int32]$CpuId7[1]),
    0
)

$ECX = [BitConverter]::ToUInt32(
    [BitConverter]::GetBytes([int32]$CpuId7[2]),
    0
)

# --------------------------------------------------------------------------
# Test the four CPU feature bits.
# --------------------------------------------------------------------------

$AVX512F = ($EBX -band (1L -shl 16)) -ne 0
$AVX512BW = ($EBX -band (1L -shl 30)) -ne 0
$AVX512VBMI = ($ECX -band (1L -shl 1)) -ne 0
$BMI2 = ($EBX -band (1L -shl 8)) -ne 0


# --------------------------------------------------------------------------
# Display the result.
# --------------------------------------------------------------------------

Write-Host ('AVX512F    : {0}' -f $AVX512F)
Write-Host ('AVX512BW   : {0}' -f $AVX512BW)
Write-Host ('AVX512VBMI : {0}' -f $AVX512VBMI)
Write-Host ('BMI2       : {0}' -f $BMI2)

Write-Host

if ($AVX512F -and $AVX512BW -and $AVX512VBMI -and $BMI2) {
    Write-Host ': VULNERABLE hardware!'
}
else {
    Write-Host ': Unaffected hardware!'
}