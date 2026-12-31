// A line that ends in "bad: <rule>" must be reported by that rule. Every other line must not.
class App {
  @GetMapping("/users")
  String users(@RequestParam String name, @RequestParam int id) throws Exception {
    statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'"); // bad: java-sql-injection
    statement.executeQuery("SELECT * FROM users WHERE id = " + id);
    PreparedStatement p = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
    p.setString(1, name);
    return find(name);
  }

  private String find(String value) throws Exception {
    String sql = "SELECT * FROM users WHERE name = '" + value + "'";
    statement.executeQuery(sql); // bad: java-sql-injection
    return "";
  }

  void legacy(HttpServletRequest request) throws Exception {
    Runtime.getRuntime().exec("ping " + request.getParameter("host")); // bad: java-command-injection
    new File("/data", request.getParameter("file")); // bad: java-path-traversal
    new File("/data", FilenameUtils.getName(request.getParameter("file")));
    new URL(request.getParameter("url")); // bad: java-ssrf
    new URL("https://api.example.com/");
    new ObjectInputStream(new ByteArrayInputStream(request.getHeader("data").getBytes())); // bad: java-unsafe-deserialization
  }
}
