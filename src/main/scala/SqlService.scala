import org.squeryl.{Session, SessionFactory}

object SqlService {
  def executeQuery(taintedSql: String): String = {
    // List only the fixed queries this endpoint is intended to expose.
    val allowedSql = Seq("SELECT 1").find(_.equalsIgnoreCase(taintedSql.trim.stripSuffix(";").trim))
      .getOrElse(throw new java.sql.SQLException("Unsupported query"))
    val session = SessionFactory.newSession
    session.bindToCurrentThread
    try {
      val stmt = Session.currentSession.connection.createStatement()
      try {
        val rs = stmt.executeQuery(allowedSql)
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
