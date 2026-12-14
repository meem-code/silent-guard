// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
import "pe"

/*
  SILENT GUARD – bundled rule set: PE structural anomalies.
  Packers are used by legitimate software too, so these rules are LOW severity "Suspicious".
*/

rule SG_PE_UPX_Packed
{
    meta:
        description = "Executable packed with UPX (common in both legitimate and malicious software)"
        verdict = "suspicious"
        severity = "low"
    condition:
        pe.is_pe and
        for 2 section in pe.sections : (
            section.name == "UPX0" or section.name == "UPX1"
        )
}

rule SG_PE_Double_Extension_Name_In_VersionInfo
{
    meta:
        description = "Executable whose original file name hides an executable behind a document extension"
        verdict = "suspicious"
        severity = "medium"
    condition:
        pe.is_pe and
        pe.version_info["OriginalFilename"] matches /\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.(exe|scr|com)$/i
}
