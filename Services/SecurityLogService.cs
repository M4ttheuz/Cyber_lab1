using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Cyber_lab1.Data;
using Cyber_lab1.Models;
using Microsoft.EntityFrameworkCore;

namespace Cyber_lab1.Services;

public record IntegrityCheckResult(bool IsValid, int TotalChecked, string Message, int? CorruptedEntryId = null);

public class SecurityLogService
{
    private readonly AppDbContext _db;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private const string GenesisHash = "GENESIS";

    public SecurityLogService(AppDbContext db, IHttpContextAccessor httpContextAccessor)
    {
        _db = db;
        _httpContextAccessor = httpContextAccessor;
    }

    public static string Sanitize(string? input, int maxLength = 300)
    {
        if (string.IsNullOrWhiteSpace(input)) return "-";

        var sb = new StringBuilder(input.Length);
        foreach (char c in input)
        {
            if (c == '\r' || c == '\n' || c == '\t' || char.IsControl(c))
            {
                sb.Append(' ');
            }
            else
            {
                sb.Append(c);
            }
        }

        string cleaned = sb.ToString().Trim();
        return cleaned.Length > maxLength ? cleaned[..maxLength] + "..." : cleaned;
    }

    private string GetClientIp()
    {
        var ctx = _httpContextAccessor.HttpContext;
        if (ctx == null) return "system";

        string? forwarded = ctx.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(forwarded))
        {
            return Sanitize(forwarded.Split(',')[0], 64);
        }

        var ip = ctx.Connection.RemoteIpAddress;
        if (ip == null) return "nieznane";
        return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString();
    }

    private static DateTime NormalizeUtc(DateTime dt)
    {
        return new DateTime(dt.Year, dt.Month, dt.Day, dt.Hour, dt.Minute, dt.Second, dt.Millisecond, DateTimeKind.Utc);
    }

    public static string ComputeEntryHash(SecurityLog entry, string previousHash)
    {
        string normalizedTime = NormalizeUtc(entry.TimestampUtc)
            .ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

        string payload = $"{normalizedTime}|{entry.Username}|{entry.IpAddress}|{entry.Action}|{entry.Description}|{entry.Outcome}|{previousHash}";
        byte[] bytes = SHA512.HashData(Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public async Task LogAsync(string? username, string action, string description, string outcome, bool evaluateRules = true)
    {
        string cleanUser = Sanitize(username, 80);
        string cleanAction = Sanitize(action, 60);
        string cleanDesc = Sanitize(description, 400);
        string cleanOutcome = Sanitize(outcome, 20);
        string ip = GetClientIp();

        var lastEntry = await _db.SecurityLogs
            .OrderByDescending(l => l.Id)
            .FirstOrDefaultAsync();

        string prevHash = lastEntry?.Hash ?? GenesisHash;

        var entry = new SecurityLog
        {
            TimestampUtc = NormalizeUtc(DateTime.UtcNow),
            Username = cleanUser,
            IpAddress = ip,
            Action = cleanAction,
            Description = cleanDesc,
            Outcome = cleanOutcome,
            PreviousHash = prevHash
        };

        entry.Hash = ComputeEntryHash(entry, prevHash);

        _db.SecurityLogs.Add(entry);
        await _db.SaveChangesAsync();

        if (evaluateRules)
        {
            await EvaluateDetectionRulesAsync(entry);
        }
    }

    private async Task EvaluateDetectionRulesAsync(SecurityLog triggerEntry)
    {
        DateTime now = DateTime.UtcNow;

        if (triggerEntry.Action == "LOGIN_FAILED" && triggerEntry.Username != "-")
        {
            DateTime windowStart = now.AddMinutes(-5);
            int failedCount = await _db.SecurityLogs.CountAsync(l =>
                l.Action == "LOGIN_FAILED" &&
                l.Username == triggerEntry.Username &&
                l.TimestampUtc >= windowStart);

            if (failedCount >= 5)
            {
                bool alreadyAlerted = await _db.SecurityAlerts.AnyAsync(a =>
                    a.RuleName == "BRUTE_FORCE_LOGIN" &&
                    a.CreatedAtUtc >= windowStart &&
                    a.Message.Contains($"'{triggerEntry.Username}'"));

                if (!alreadyAlerted)
                {
                    string msg = $"ALERT BEZPIECZEŃSTWA: Wykryto {failedCount} nieudanych prób logowania na konto '{triggerEntry.Username}' w ciągu ostatnich 5 minut (ostatnie IP: {triggerEntry.IpAddress}).";
                    await RaiseAlertAsync("BRUTE_FORCE_LOGIN", triggerEntry.Username, msg);
                }
            }
        }

        if ((triggerEntry.Action == "USER_BLOCKED" || triggerEntry.Action == "USER_DELETED") &&
            triggerEntry.Outcome == "Sukces")
        {
            DateTime windowStart = now.AddMinutes(-10);
            int adminActionsCount = await _db.SecurityLogs.CountAsync(l =>
                (l.Action == "USER_BLOCKED" || l.Action == "USER_DELETED") &&
                l.Outcome == "Sukces" &&
                l.Username == triggerEntry.Username &&
                l.TimestampUtc >= windowStart);

            if (adminActionsCount >= 3)
            {
                bool alreadyAlerted = await _db.SecurityAlerts.AnyAsync(a =>
                    a.RuleName == "MASS_USER_BLOCK_DELETE" &&
                    a.CreatedAtUtc >= windowStart &&
                    a.Message.Contains($"'{triggerEntry.Username}'"));

                if (!alreadyAlerted)
                {
                    string msg = $"ALERT BEZPIECZEŃSTWA: Administrator '{triggerEntry.Username}' zablokował lub usunął {adminActionsCount} kont w ciągu ostatnich 10 minut.";
                    await RaiseAlertAsync("MASS_USER_BLOCK_DELETE", triggerEntry.Username, msg);
                }
            }
        }
    }

    private async Task RaiseAlertAsync(string ruleName, string subjectUser, string message)
    {
        _db.SecurityAlerts.Add(new SecurityAlert
        {
            CreatedAtUtc = NormalizeUtc(DateTime.UtcNow),
            RuleName = ruleName,
            Message = message,
            IsAcknowledged = false
        });
        await _db.SaveChangesAsync();

        await LogAsync(subjectUser, $"ALERT_{ruleName}", message, "Alert", evaluateRules: false);
    }

    public async Task<IntegrityCheckResult> VerifyIntegrityAsync()
    {
        var logs = await _db.SecurityLogs
            .OrderBy(l => l.Id)
            .AsNoTracking()
            .ToListAsync();

        if (logs.Count == 0)
        {
            return new IntegrityCheckResult(true, 0, "Dziennik jest pusty - brak wpisów do weryfikacji.");
        }

        string expectedPrevHash = GenesisHash;

        foreach (var entry in logs)
        {
            if (!string.Equals(entry.PreviousHash, expectedPrevHash, StringComparison.OrdinalIgnoreCase))
            {
                return new IntegrityCheckResult(
                    false,
                    logs.Count,
                    $"WYKRYTO INGERENCJĘ! Przerwany łańcuch SHA-512 przy wpisie ID = {entry.Id} (czas: {entry.TimestampUtc:yyyy-MM-dd HH:mm:ss} UTC, akcja: {entry.Action}). Poprzedni wpis został usunięty lub zmodyfikowany.",
                    entry.Id);
            }

            string recalculatedHash = ComputeEntryHash(entry, expectedPrevHash);
            if (!string.Equals(entry.Hash, recalculatedHash, StringComparison.OrdinalIgnoreCase))
            {
                return new IntegrityCheckResult(
                    false,
                    logs.Count,
                    $"WYKRYTO INGERENCJĘ! Niezgodny skrót SHA-512 we wpisie ID = {entry.Id} (czas: {entry.TimestampUtc:yyyy-MM-dd HH:mm:ss} UTC, akcja: {entry.Action}). Zawartość wpisu została ręcznie zmodyfikowana.",
                    entry.Id);
            }

            expectedPrevHash = entry.Hash;
        }

        return new IntegrityCheckResult(
            true,
            logs.Count,
            $"DZIENNIK NIENARUSZONY. Zweryfikowano poprawnie {logs.Count} wpisów łańcuchem SHA-512.");
    }
}