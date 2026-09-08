package com.acme.backend;

import java.util.List;
import com.acme.backend.Repo;

@RestController
@RequestMapping("/api")
public class Svc {

    private final Repo repo;

    public Svc(Repo repo) {
        this.repo = repo;
    }

    @GetMapping("/users/{id}")
    public User getUser(@PathVariable Long id) {
        return repo.find(id);
    }

    private void audit() {
        Runtime.getRuntime().exec("logger done");
    }
}

interface Repo {
    User find(Long id);
}

enum Role { ADMIN, USER }
