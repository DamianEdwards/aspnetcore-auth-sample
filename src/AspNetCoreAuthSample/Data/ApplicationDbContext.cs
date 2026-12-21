using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace AspNetCoreAuthSample.Data;

public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : IdentityDbContext<ApplicationUser>(options)
{
    public DbSet<SignInEvent> SignInEvents => Set<SignInEvent>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.Entity<SignInEvent>(entity =>
        {
            entity.HasOne<ApplicationUser>().WithMany().HasForeignKey(e => e.UserId).OnDelete(DeleteBehavior.Cascade);
            entity.HasIndex(e => new { e.UserId, e.OccurredAt });
            entity.Property(e => e.Outcome).HasConversion<string>().HasMaxLength(32);
            entity.Property(e => e.Method).HasConversion<string>().HasMaxLength(32);
            entity.Property(e => e.Client).HasMaxLength(200);
        });
    }
}
