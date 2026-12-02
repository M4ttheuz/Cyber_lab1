using Cyber_lab1.Models;
using Microsoft.EntityFrameworkCore;

namespace Cyber_lab1.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

    public DbSet<User> Users => Set<User>();
    public DbSet<PasswordHistory> PasswordHistories => Set<PasswordHistory>();
    public DbSet<ForbiddenWord> ForbiddenWords => Set<ForbiddenWord>();
    public DbSet<SystemSettings> Settings => Set<SystemSettings>();
    public DbSet<SecurityLog> SecurityLogs => Set<SecurityLog>();
    public DbSet<SecurityAlert> SecurityAlerts => Set<SecurityAlert>();

    public override int SaveChanges()
    {
        EnforceAppendOnlyLogs();
        return base.SaveChanges();
    }

    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        EnforceAppendOnlyLogs();
        return base.SaveChangesAsync(cancellationToken);
    }

    private void EnforceAppendOnlyLogs()
    {
        bool tampered = ChangeTracker.Entries<SecurityLog>()
            .Any(e => e.State == EntityState.Modified || e.State == EntityState.Deleted);

        if (tampered)
        {
            throw new InvalidOperationException("Ochrona dziennika: edycja oraz usuwanie wpisów bezpieczeństwa są zabronione.");
        }
    }

    public static void Seed(AppDbContext db)
    {
        db.Database.EnsureCreated();

        db.Database.ExecuteSqlRaw(@"
            CREATE TABLE IF NOT EXISTS ""SecurityLogs"" (
                ""Id"" INTEGER NOT NULL CONSTRAINT ""PK_SecurityLogs"" PRIMARY KEY AUTOINCREMENT,
                ""TimestampUtc"" TEXT NOT NULL,
                ""Username"" TEXT NOT NULL,
                ""IpAddress"" TEXT NOT NULL,
                ""Action"" TEXT NOT NULL,
                ""Description"" TEXT NOT NULL,
                ""Outcome"" TEXT NOT NULL,
                ""PreviousHash"" TEXT NOT NULL,
                ""Hash"" TEXT NOT NULL
            );");

        db.Database.ExecuteSqlRaw(@"
            CREATE TABLE IF NOT EXISTS ""SecurityAlerts"" (
                ""Id"" INTEGER NOT NULL CONSTRAINT ""PK_SecurityAlerts"" PRIMARY KEY AUTOINCREMENT,
                ""CreatedAtUtc"" TEXT NOT NULL,
                ""RuleName"" TEXT NOT NULL,
                ""Message"" TEXT NOT NULL,
                ""IsAcknowledged"" INTEGER NOT NULL,
                ""AcknowledgedBy"" TEXT NULL,
                ""AcknowledgedAtUtc"" TEXT NULL
            );");

        if (db.Users.Any()) return;

        db.Settings.Add(new SystemSettings());

        string[] words = { "ubb", "bielsko", "mod1", "wiosna", "lato", "jesien", "zima", "styczen", "luty", "marzec", "kwiecien", "maj", "czerwiec", "lipiec", "sierpien", "wrzesien", "pazdziernik", "listopad", "grudzien" };
        foreach (var w in words) db.ForbiddenWords.Add(new ForbiddenWord { Word = w });

        string defaultHash = BCrypt.Net.BCrypt.HashPassword("DlugieHasloStartowe123!");
        var users = new List<User>
        {
            new() { Username = "ADMIN", Role = "Administrator", PasswordHash = defaultHash },
            new() { Username = "kierownik1", Role = "Kierownik", PasswordHash = defaultHash },
            new() { Username = "redaktor1", Role = "Redaktor", PasswordHash = defaultHash },
            new() { Username = "redaktor2", Role = "Redaktor", PasswordHash = defaultHash },
            new() { Username = "pracownik1", Role = "Pracownik", PasswordHash = defaultHash },
            new() { Username = "pracownik2", Role = "Pracownik", PasswordHash = defaultHash },
            new() { Username = "czytelnik1", Role = "Czytelnik", PasswordHash = defaultHash },
            new() { Username = "czytelnik2", Role = "Czytelnik", PasswordHash = defaultHash }
        };

        db.Users.AddRange(users);
        db.SaveChanges();

        foreach (var u in db.Users)
            db.PasswordHistories.Add(new PasswordHistory { UserId = u.Id, PasswordHash = u.PasswordHash });

        db.SaveChanges();
    }
}