import org.squeryl.{Session, SessionFactory}

object SqlService {
  def executeQuery(taintedSql: String): String = {
    // Only the database health check is supported; list any future queries here as fixed SQL.
    val sql = List("SELECT 1").find(_.equalsIgnoreCase(taintedSql.trim))
    if (sql.isEmpty) return ""
    val session = SessionFactory.newSession
    session.bindToCurrentThread
    try {
      val stmt = Session.currentSession.connection.createStatement()
      try {
        val rs = stmt.executeQuery(sql.get)
        try {
          val md = rs.getMetaData
          val n = md.getColumnCount
          if (rs.next()) {
            (1 to n).map(j => Option(rs.getObject(j)).fold("")(_.toString)).mkString(",")
          } else ""
        } finally {
          rs.close()
        }
      } finally {
        stmt.close()
      }
    } finally {
      session.unbindFromCurrentThread
      session.cleanup
    }
  }
}
