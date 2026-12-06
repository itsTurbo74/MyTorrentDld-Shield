rule EICAR_Test_Signature {
    meta:
        description = "Standard EICAR antivirus test string"
        severity = "HIGH"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Obfuscated_PowerShell_Or_Script_Dropper {
    meta:
        description = "Obfuscated PowerShell or script download-and-execute payload"
        severity = "HIGH"
    strings:
        $ps1 = "-EncodedCommand" nocase ascii wide
        $ps2 = "Invoke-Expression" nocase ascii wide
        $ps3 = "DownloadString" nocase ascii wide
        $ps4 = "FromBase64String" nocase ascii wide
        $vbs = "WScript.Shell" nocase ascii wide
        $hta = "mshta.exe" nocase ascii wide
    condition:
        2 of them
}

rule Malicious_LNK_Or_Shortcut_Command {
    meta:
        description = "Windows Shortcut (.lnk) invoking cmd, powershell, mshta, or bitsadmin"
        severity = "HIGH"
    strings:
        $lnk_magic = { 4C 00 00 00 01 14 02 00 }
        $c1 = "powershell" nocase ascii wide
        $c2 = "cmd.exe" nocase ascii wide
        $c3 = "mshta" nocase ascii wide
        $c4 = "bitsadmin" nocase ascii wide
    condition:
        $lnk_magic at 0 and (1 of ($c*))
}

rule Embedded_PE_Header_In_Media_Or_Document {
    meta:
        description = "Windows PE executable header (MZ + PE\\0\\0) embedded inside non-executable file"
        severity = "HIGH"
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        uint16(0) != 0x5A4D and $mz and $pe in (@mz[1]..@mz[1] + 512)
}
