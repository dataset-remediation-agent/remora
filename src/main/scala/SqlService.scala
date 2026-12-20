import org.squeryl.{Session, SessionFactory}

object SqlService {
  def executeQuery(taintedSql: String): String = {
    // This endpoint accepts a scalar literal, not arbitrary SQL.
    val integerSelect = "(?i)SELECT\\s+([+-]?[0-9]{1,100})\\s*;?".r
    val stringSelect = "(?i)SELECT\\s+'((?:[^']|'')*)'\\s*;?".r
    val literal = taintedSql.trim match {
      case integerSelect(value) => Left(new java.math.BigDecimal(value))
      case stringSelect(value) => Right(value.replace("''", "'"))
      case _ => return "Only SELECT queries with one integer or string literal are supported"
    }
    val session = SessionFactory.newSession
    session.bindToCurrentThread
    try {
      val stmt = Session.currentSession.connection.prepareStatement("SELECT ?")
      try {
        //CWE-89
        //SINK
        literal match {
          case Left(value) => stmt.setBigDecimal(1, value)
          case Right(value) => stmt.setString(1, value)
        }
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
