import org.squeryl.{Session, SessionFactory}

object SqlService {
  def executeQuery(taintedSql: String): String = {
    // The in-memory database has no application tables; support scalar integer queries only.
    val integerQuery = "(?i)SELECT\\s+([+-]?[0-9]+)\\s*;?".r
    val value = taintedSql.trim match {
      case integerQuery(number) =>
        number.toIntOption.getOrElse(throw new IllegalArgumentException("Expected a SELECT with a 32-bit integer literal"))
      case _ => throw new IllegalArgumentException("Expected a SELECT with a 32-bit integer literal")
    }
    val session = SessionFactory.newSession
    session.bindToCurrentThread
    try {
      val stmt = Session.currentSession.connection.prepareStatement("SELECT CAST(? AS INTEGER)")
      try {
        stmt.setInt(1, value)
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
