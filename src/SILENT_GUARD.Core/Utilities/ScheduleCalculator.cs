// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Models;

namespace SilentGuard.Core.Utilities;

public static class ScheduleCalculator
{
    /// <summary>
    /// Returns the next scheduled scan time (local), or null when scheduling is off.
    /// A value in the past means "due now" (e.g. the PC was off at the scheduled time).
    /// </summary>
    public static DateTimeOffset? NextRun(AppSettings settings, DateTimeOffset now, DateTimeOffset? lastRun)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (!settings.ScheduledScanEnabled)
        {
            return null;
        }

        var local = now.ToLocalTime();
        for (var d = 0; d <= 7; d++)
        {
            var day = local.Date.AddDays(d);
            if (settings.ScheduledScanDay is { } dow && day.DayOfWeek != dow)
            {
                continue;
            }

            if (lastRun is { } lr && lr.ToLocalTime().Date >= day)
            {
                continue; // already ran on (or after) that day
            }

            return new DateTimeOffset(day + settings.ScheduledScanTime, local.Offset);
        }

        return null;
    }
}
