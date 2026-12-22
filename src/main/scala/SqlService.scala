import org.squeryl.{Session, SessionFactory}

object SqlService {
  def executeQuery(taintedSql: String): String = {
    val session = SessionFactory.newSession
    session.bindToCurrentThread
    try {
      // This endpoint has no application tables to query; support scalar integer queries only.
      val scalarQuery = "(?i)SELECT\\s+([+-]?[0-9]{1,1000});?".r
      val value = taintedSql.trim match {
        case scalarQuery(number) => new java.math.BigDecimal(number)
        case _ => throw new java.sql.SQLException("Only SELECT with a single integer literal is supported")
      }
      val stmt = Session.currentSession.connection.prepareStatement("SELECT CAST(? AS NUMERIC(1000, 0))")
      try {
        stmt.setBigDecimal(1, value)
        val rs = stmt.executeQuery()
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
