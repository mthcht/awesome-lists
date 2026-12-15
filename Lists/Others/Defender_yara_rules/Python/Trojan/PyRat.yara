rule Trojan_Python_PyRat_PA_2147984261_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Python/PyRat.PA!MTB"
        threat_id = "2147984261"
        type = "Trojan"
        platform = "Python: Python scripts"
        family = "PyRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {70 00 79 00 74 00 68 00 6f 00 6e 00 [0-2] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_2 = ".py" wide //weight: 1
        $x_4_3 = "\\ProgramData\\Microsoft\\DeviceSync\\b2\\py39\\" wide //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

