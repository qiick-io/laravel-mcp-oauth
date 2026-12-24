### Fixed

- **Discovery documents** answer 404 to every method while OAuth is off, like a
  path that does not exist. `POST`, `PUT`, `PATCH` and `DELETE` answered 405 and
  `OPTIONS` 200, which showed that the package is installed. With OAuth on, a
  plain `OPTIONS` now answers 405, like the other endpoints; CORS preflights are
  still answered by Laravel's `HandleCors`.
