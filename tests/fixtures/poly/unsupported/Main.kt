package com.acme.mobile

class Greeter(val name: String) {
    fun greet(): String = "hi $name"
}

fun main() {
    println(Greeter("world").greet())
}
