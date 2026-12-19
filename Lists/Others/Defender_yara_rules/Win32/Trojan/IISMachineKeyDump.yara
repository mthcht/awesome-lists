rule Trojan_Win32_IISMachineKeyDump_A_2147984814_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/IISMachineKeyDump.A!cmd"
        threat_id = "2147984814"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "IISMachineKeyDump"
        severity = "Critical"
        info = "cmd: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "machinekey" wide //weight: 1
        $x_1_2 = "validationkeyinternal" wide //weight: 1
        $x_1_3 = "decryptionkeyinternal" wide //weight: 1
        $x_1_4 = "getproperty" wide //weight: 1
        $x_1_5 = "getvalue" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

