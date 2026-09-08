<?php

namespace App\Http;

use App\Models\User;
use App\Repo;

class UserController
{
    private $repo;

    public function __construct(Repo $repo)
    {
        $this->repo = $repo;
    }

    public function getUser($id)
    {
        return User::where('id', $id)->first();
    }

    private function run($cmd)
    {
        return shell_exec($cmd);
    }
}

interface Repo
{
    public function find($id);
}

function bootstrap()
{
    return new UserController(null);
}

Route::get('/users/{id}', [UserController::class, 'getUser']);
