object FileReadService {
  def readPath(filePath: String): String = {
    //CWE-22
    //SINK
    val config = com.typesafe.config.ConfigFactory.load()
    val base = java.nio.file.Paths.get(config.getString("api.file-read-directory")).toRealPath()
    val requested = base.resolve(filePath)
    require(requested.normalize().startsWith(base), "Invalid file path")
    val target = requested.toRealPath()
    require(target != base && target.startsWith(base), "Invalid file path")
    os.read(os.Path(target))
  }
}
