using System.Text;
using Cyber_lab1.Data;
using Cyber_lab1.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Cyber_lab1.Controllers;

[Authorize(Roles = "Administrator")]
public class LogsController : Controller
{
    private readonly AppDbContext _db;
    private readonly SecurityLogService _log;

    public LogsController(AppDbContext db, SecurityLogService log)
    {
        _db = db;
        _log = log;
    }

    private string AdminName => User.Identity?.Name ?? "ADMIN";

    public async Task<IActionResult> Index(string? username, string? actionType, DateTime? dateFrom, DateTime? dateTo)
    {
        var query = _db.SecurityLogs.AsNoTracking().AsQueryable();

        if (!string.IsNullOrWhiteSpace(username))
        {
            string u = username.Trim();
            query = query.Where(l => l.Username.Contains(u));
        }

        if (!string.IsNullOrWhiteSpace(actionType))
        {
            query = query.Where(l => l.Action == actionType);
        }

        if (dateFrom.HasValue)
        {
            var fromUtc = DateTime.SpecifyKind(dateFrom.Value.Date, DateTimeKind.Utc);
            query = query.Where(l => l.TimestampUtc >= fromUtc);
        }

        if (dateTo.HasValue)
        {
            var toUtc = DateTime.SpecifyKind(dateTo.Value.Date.AddDays(1), DateTimeKind.Utc);
            query = query.Where(l => l.TimestampUtc < toUtc);
        }

        ViewBag.FilterUsername = username;
        ViewBag.FilterAction = actionType;
        ViewBag.FilterDateFrom = dateFrom?.ToString("yyyy-MM-dd");
        ViewBag.FilterDateTo = dateTo?.ToString("yyyy-MM-dd");
        ViewBag.AvailableActions = await _db.SecurityLogs
            .Select(l => l.Action)
            .Distinct()
            .OrderBy(a => a)
            .ToListAsync();

        ViewBag.Alerts = await _db.SecurityAlerts
            .OrderByDescending(a => a.Id)
            .Take(20)
            .ToListAsync();

        var logs = await query.OrderByDescending(l => l.Id).ToListAsync();
        return View(logs);
    }

    [HttpPost]
    public async Task<IActionResult> VerifyIntegrity()
    {
        var result = await _log.VerifyIntegrityAsync();

        await _log.LogAsync(
            AdminName,
            "LOGS_INTEGRITY_VERIFIED",
            $"Uruchomiono weryfikację łańcucha SHA-512. Wynik: {(result.IsValid ? "NIENARUSZONY" : "WYKRYTO INGERENCJĘ")}.",
            result.IsValid ? "Sukces" : "Błąd",
            evaluateRules: false);

        TempData["IntegrityValid"] = result.IsValid;
        TempData["IntegrityMsg"] = result.Message;
        return RedirectToAction("Index");
    }

    [HttpGet]
    public async Task<IActionResult> ExportCsv(string? username, string? actionType, DateTime? dateFrom, DateTime? dateTo)
    {
        await _log.LogAsync(
            AdminName,
            "LOGS_EXPORTED",
            $"Wyeksportowano dziennik zdarzeń do pliku CSV (filtry: user='{username ?? "*"}', akcja='{actionType ?? "*"}').",
            "Sukces",
            evaluateRules: false);

        var query = _db.SecurityLogs.AsNoTracking().AsQueryable();

        if (!string.IsNullOrWhiteSpace(username))
            query = query.Where(l => l.Username.Contains(username.Trim()));
        if (!string.IsNullOrWhiteSpace(actionType))
            query = query.Where(l => l.Action == actionType);
        if (dateFrom.HasValue)
            query = query.Where(l => l.TimestampUtc >= DateTime.SpecifyKind(dateFrom.Value.Date, DateTimeKind.Utc));
        if (dateTo.HasValue)
            query = query.Where(l => l.TimestampUtc < DateTime.SpecifyKind(dateTo.Value.Date.AddDays(1), DateTimeKind.Utc));

        var logs = await query.OrderBy(l => l.Id).ToListAsync();

        var sb = new StringBuilder();
        sb.AppendLine("Id;TimestampUtc;Username;IpAddress;Action;Description;Outcome;PreviousHash;Hash");
        foreach (var l in logs)
        {
            string desc = l.Description.Replace(";", ",");
            sb.AppendLine($"{l.Id};{l.TimestampUtc:yyyy-MM-dd HH:mm:ss.fff} UTC;{l.Username};{l.IpAddress};{l.Action};{desc};{l.Outcome};{l.PreviousHash};{l.Hash}");
        }

        byte[] preamble = Encoding.UTF8.GetPreamble();
        byte[] content = Encoding.UTF8.GetBytes(sb.ToString());
        byte[] fileBytes = preamble.Concat(content).ToArray();

        return File(fileBytes, "text/csv; charset=utf-8", $"security_logs_{DateTime.UtcNow:yyyyMMdd_HHmmss}Z.csv");
    }

    [HttpPost]
    public async Task<IActionResult> AcknowledgeAlert(int id, string? returnUrl)
    {
        var alert = await _db.SecurityAlerts.FindAsync(id);
        if (alert != null && !alert.IsAcknowledged)
        {
            alert.IsAcknowledged = true;
            alert.AcknowledgedBy = AdminName;
            alert.AcknowledgedAtUtc = DateTime.UtcNow;
            await _db.SaveChangesAsync();
        }

        if (!string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl))
            return Redirect(returnUrl);

        return RedirectToAction("Index");
    }
}