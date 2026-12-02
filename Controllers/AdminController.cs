using System.Security.Cryptography;
using Cyber_lab1.Data;
using Cyber_lab1.Models;
using Cyber_lab1.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Cyber_lab1.Controllers;

[Authorize(Roles = "Administrator")]
public class AdminController : Controller
{
    private readonly AppDbContext _db;
    private readonly SecurityLogService _log;
    private static readonly string[] OtpWords = { "rower", "szosa", "gory", "kawa", "las", "wiatr", "most", "rzeka", "slonce", "trasa" };

    public AdminController(AppDbContext db, SecurityLogService log)
    {
        _db = db;
        _log = log;
    }

    private string AdminName => User.Identity?.Name ?? "ADMIN";

    private string GenerateOtp()
    {
        string w1 = OtpWords[RandomNumberGenerator.GetInt32(OtpWords.Length)];
        string w2 = OtpWords[RandomNumberGenerator.GetInt32(OtpWords.Length)];
        string w3 = OtpWords[RandomNumberGenerator.GetInt32(OtpWords.Length)];
        int digits = RandomNumberGenerator.GetInt32(10, 100);
        return $"{w1}-{w2}-{w3}-{digits}";
    }

    public async Task<IActionResult> Index()
    {
        ViewBag.Settings = await _db.Settings.FirstAsync();
        ViewBag.Words = await _db.ForbiddenWords.ToListAsync();
        var users = await _db.Users.ToListAsync();
        return View(users);
    }

    [HttpPost]
    public async Task<IActionResult> CreateUser(string username, string role)
    {
        string otp = GenerateOtp();
        var user = new User
        {
            Username = username,
            Role = role,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(otp),
            MustChangePassword = true,
            IsOtp = true,
            OtpExpiresAt = DateTime.UtcNow.AddHours(12)
        };
        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        await _log.LogAsync(AdminName, "USER_CREATED", $"Utworzono konto '{username}' z rolą '{role}' i hasłem OTP.", "Sukces");

        TempData["OtpMsg"] = $"Utworzono konto {username}. Hasło jednorazowe (ważne 12h): {otp}";
        return RedirectToAction("Index");
    }

    [HttpPost]
    public async Task<IActionResult> ResetPassword(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user != null)
        {
            string otp = GenerateOtp();
            user.PasswordHash = BCrypt.Net.BCrypt.HashPassword(otp);
            user.MustChangePassword = true;
            user.IsOtp = true;
            user.OtpExpiresAt = DateTime.UtcNow.AddHours(12);
            await _db.SaveChangesAsync();

            await _log.LogAsync(AdminName, "PASSWORD_RESET_OTP", $"Zresetowano hasło (wygenerowano OTP) dla użytkownika '{user.Username}'.", "Sukces");
            TempData["OtpMsg"] = $"Zresetowano hasło dla {user.Username}. Nowe OTP (ważne 12h): {otp}";
        }
        return RedirectToAction("Index");
    }

    [HttpPost]
    public async Task<IActionResult> ChangeRole(int id, string role)
    {
        var user = await _db.Users.FindAsync(id);
        if (user != null && user.Username != "ADMIN")
        {
            string oldRole = user.Role;
            user.Role = role;
            await _db.SaveChangesAsync();

            await _log.LogAsync(AdminName, "ROLE_CHANGED", $"Zmieniono rolę użytkownika '{user.Username}' z '{oldRole}' na '{role}'.", "Sukces");
        }
        return RedirectToAction("Index");
    }

    [HttpPost]
    public async Task<IActionResult> ToggleBlock(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user != null && user.Username != "ADMIN")
        {
            user.IsBlocked = !user.IsBlocked;
            await _db.SaveChangesAsync();

            if (user.IsBlocked)
                await _log.LogAsync(AdminName, "USER_BLOCKED", $"Zablokowano konto użytkownika '{user.Username}'.", "Sukces");
            else
                await _log.LogAsync(AdminName, "USER_UNBLOCKED", $"Odblokowano konto użytkownika '{user.Username}'.", "Sukces");
        }
        return RedirectToAction("Index");
    }

    [HttpPost]
    public async Task<IActionResult> DeleteUser(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user != null && user.Username != "ADMIN")
        {
            string deletedUsername = user.Username;
            _db.Users.Remove(user);
            await _db.SaveChangesAsync();

            await _log.LogAsync(AdminName, "USER_DELETED", $"Usunięto konto użytkownika '{deletedUsername}'.", "Sukces");
        }
        return RedirectToAction("Index");
    }

    [HttpPost]
    public async Task<IActionResult> UpdateSettings(int minLen, bool enforceWords, int validityDays, int sessionMinutes, int maxAttempts)
    {
        var s = await _db.Settings.FirstAsync();
        s.MinPasswordLength = minLen;
        s.EnforceForbiddenWords = enforceWords;
        s.PasswordValidityDays = validityDays;
        s.SessionTimeoutMinutes = sessionMinutes;
        s.MaxFailedAttempts = maxAttempts;
        await _db.SaveChangesAsync();

        await _log.LogAsync(AdminName, "SETTINGS_UPDATED",
            $"Zaktualizowano politykę: minLen={minLen}, slownik={enforceWords}, waznosc={validityDays}d, sesja={sessionMinutes}m, maxProb={maxAttempts}.",
            "Sukces");
        return RedirectToAction("Index");
    }

    [HttpPost]
    public async Task<IActionResult> AddWord(string word)
    {
        if (!string.IsNullOrWhiteSpace(word))
        {
            string cleanWord = word.Trim().ToLower();
            _db.ForbiddenWords.Add(new ForbiddenWord { Word = cleanWord });
            await _db.SaveChangesAsync();

            await _log.LogAsync(AdminName, "FORBIDDEN_WORD_ADDED", $"Dodano słowo zakazane: '{cleanWord}'.", "Sukces");
        }
        return RedirectToAction("Index");
    }

    [HttpPost]
    public async Task<IActionResult> DeleteWord(int id)
    {
        var w = await _db.ForbiddenWords.FindAsync(id);
        if (w != null)
        {
            string removed = w.Word;
            _db.ForbiddenWords.Remove(w);
            await _db.SaveChangesAsync();

            await _log.LogAsync(AdminName, "FORBIDDEN_WORD_DELETED", $"Usunięto słowo zakazane: '{removed}'.", "Sukces");
        }
        return RedirectToAction("Index");
    }
}