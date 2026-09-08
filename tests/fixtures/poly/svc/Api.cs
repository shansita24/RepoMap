using System;
using System.Data.SqlClient;

namespace Acme.Svc
{
    [ApiController]
    [Route("api/[controller]")]
    public class UserController : ControllerBase
    {
        private readonly IRepo _repo;

        public UserController(IRepo repo)
        {
            _repo = repo;
        }

        [HttpGet("{id}")]
        public User GetUser(long id)
        {
            var cmd = new SqlCommand($"SELECT * FROM Users WHERE Id = {id}");
            return _repo.Find(id);
        }
    }

    public interface IRepo
    {
        User Find(long id);
    }

    public record User(long Id, string Name);

    public enum Role { Admin, User }
}
